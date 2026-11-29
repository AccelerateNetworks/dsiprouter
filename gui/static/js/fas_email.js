;(function (window, document) {
  'use strict';

  /*
   * FAS trouble-report email composer for the Carrier Records page.
   *
   * Takes the calls matching the grid's filters, sorts the suspicious ones into
   * sections (media IP mismatch per actual-media vendor, known FAS vendor,
   * one-way audio, manually flagged), and fills the templates stored by
   * /enhanced-cdrs/fas-email/templates into a subject + body that can be
   * pasted into a mail client with the call tables intact. Nothing is sent
   * from here.
   *
   * Depends on window.EnhancedCdrs (exposed at the end of enhanced_cdrs.js)
   * for row data, the grid's last request, and media IP label lookups.
   */

  var BASE = window.location.origin + '/enhanced-cdrs/fas-email';
  var RECORDINGS_BATCH_BASE = window.location.origin + '/enhanced-cdrs/api/recordings/batch';

  // call_id -> presigned URL (7-day expiry, safe to embed in the email itself --
  // see getCallRecordingsBatch()'s docstring for why that's a different link
  // than the one used elsewhere in the GUI). A call_id present with value
  // `null` means "already checked, no recording" -- not re-fetched again.
  var recordingUrlCache = {};

  // [template key, field label, textarea rows]
  var TEMPLATE_FIELDS = [
    ['subject',                   'Subject',                                        1],
    ['intro',                     'Greeting / intro',                               3],
    ['section_media_ip_mismatch', 'Section: media IP mismatch (first vendor)',      3],
    ['section_media_ip_mismatch_more_intro', 'Media IP mismatch: lead-in before the other vendors', 1],
    ['section_media_ip_mismatch_more', 'Media IP mismatch: header for each other vendor', 1],
    ['section_known_fas',         'Section: known FAS media IPs',                   3],
    ['section_one_way_audio',     'Section: one-way audio',                         3],
    ['section_manual',            'Section: manually flagged',                      3],
    ['section_other',             'Section: other (unflagged) calls',               1],
    ['pitch',                     'Pitch (after the first section paragraph)',      4],
    ['signature',                 'Signature',                                      4],
    ['known_fas_labels',          'Known FAS vendors (media IP labels, one per line)', 3]
  ];

  var FAS_PLACEHOLDERS = [
    '{carrier}', '{top_destination}', '{and_other_destinations}', '{destination_kind}',
    '{call_count}', '{also}', '{vendors}', '{actual_source}', '{actual_org}', '{actual_where}', '{actual_ips}',
    '{actual_label}'
  ];

  // Sections in email order. media_ip_mismatch is split further, one section
  // per actual-media vendor (see buildSections()).
  var SECTION_ORDER = ['media_ip_mismatch', 'known_fas', 'one_way_audio', 'manual', 'other'];
  var SECTION_BADGE = {
    media_ip_mismatch: ['warning', 'media IP mismatch'],
    known_fas:         ['danger',  'known FAS'],
    one_way_audio:     ['danger',  'one-way audio'],
    manual:            ['secondary', 'manual'],
    other:             ['info',    'other']
  };

  var MAX_CALLS = 500;

  var TABLE_HEADERS = ['Call Start', 'Call Duration', 'SIP Code', 'Call Direction', 'Source',
                       'Destination', 'LRN', 'Recipient Carrier', 'Media IP', 'Recording'];

  var templates = null;    // key -> text (saved override or default)
  var defaults  = null;    // key -> built-in default text
  var contacts  = [];      // [{name, email}], most recently used first
  var calls     = [];      // [{row, info}] for every loaded row
  var selected  = {};      // call_id -> bool
  var ipIntel   = {};      // ip -> {asn, org, isp, rdns} or null

  var $modal, $status;

  // -------------------------------------------------------------------------
  // Small helpers
  // -------------------------------------------------------------------------

  function api() { return window.EnhancedCdrs; }

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function status(msg, isError) {
    $status.text(msg || '').toggleClass('text-danger', !!isError).toggleClass('text-muted', !isError);
  }

  function ajaxError(xhr) {
    return (xhr.responseJSON && xhr.responseJSON.error) || xhr.statusText || 'request failed';
  }

  function fill(tpl, ctx) {
    return String(tpl || '').replace(/\{([a-z_]+)\}/g, function (m, key) {
      return ctx.hasOwnProperty(key) ? ctx[key] : m;
    });
  }

  function distinct(arr) {
    var seen = {};
    return arr.filter(function (v) {
      if (!v || seen[v]) return false;
      seen[v] = true;
      return true;
    });
  }

  /** Carriers get numbers without the leading '+', as in the hand-written reports. */
  function tn(v) {
    return String(v == null ? '' : v).replace(/^\+/, '');
  }

  /** Labels like "Zayo?" mark an unconfirmed guess -- fine in the tables, odd in prose. */
  function prose(label) {
    return String(label || '').replace(/\?+$/, '');
  }

  function slash24(ip) {
    var p = String(ip).split('.');
    return p.length === 4 ? p[0] + '.' + p[1] + '.' + p[2] + '.0/24' : ip;
  }

  /** call_start_time may arrive as an RFC 1123 string (Flask-serialized datetime). */
  function fmtTime(v) {
    if (!v) return '';
    if (/GMT$/.test(v)) {
      var d = new Date(v);
      if (!isNaN(d)) {
        var pad = function (n) { return (n < 10 ? '0' : '') + n; };
        return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()) + ' ' +
          pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds());
      }
    }
    return String(v);
  }

  /** Lowercase alphanumerics only, so "VendorA?" matches "Vendor A Solutions Corp". */
  function squash(v) {
    return String(v || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  }

  /** [{name, key}] from the known FAS vendors template, key = squash(name). */
  function knownFasVendors() {
    return String(templates.known_fas_labels || '').split(/[\n,]/).map(function (l) {
      l = l.trim();
      return { name: l, key: squash(l) };
    }).filter(function (v) { return v.key.length >= 4; });
  }

  /**
   * The known FAS vendor an IP belongs to, if any: by its media IP label, or
   * -- for IPs nobody has labeled yet -- by its ISP/org name containing the
   * vendor's name (e.g. an unlabeled 198.51.100.37 whose ISP is "Perfect
   * International, Inc").
   */
  function knownVendorOf(ip, known) {
    var lbl = squash(api().lookupLabel(ip));
    var intel = ipIntel[ip];
    var names = intel ? [squash(intel.isp), squash(intel.org)] : [];
    for (var i = 0; i < known.length; i++) {
      if (lbl === known[i].key) return known[i].name;
      if (names.some(function (n) { return n && n.indexOf(known[i].key) !== -1; })) return known[i].name;
    }
    return null;
  }

  /** "A", "A and B", "A, B and C" */
  function joinList(arr) {
    if (arr.length < 2) return arr.join('');
    return arr.slice(0, -1).join(', ') + ' and ' + arr[arr.length - 1];
  }

  function labeled(ip) {
    var lbl = api().lookupLabel(ip);
    return lbl ? lbl + ' (' + ip + ')' : ip;
  }

  function rcptCarrier(row) {
    var company = row.lrn_company, type = row.lrn_companytype;
    if (!company) {
      var info = api().lrnCarrier(api().npanxxFromLrn(row.lrn));
      if (info) { company = info.company; type = info.companytype; }
    }
    return company ? company + (type ? ' ' + type : '') : '';
  }

  // -------------------------------------------------------------------------
  // Classification
  // -------------------------------------------------------------------------

  /**
   * Work out which section a call belongs in. Priority: a known FAS vendor's
   * IP anywhere in the media path, then a media IP mismatch (RTP from an IP
   * the SDP didn't advertise, or the media_ip_mismatch flag), then one-way
   * audio, then a manual flag. Anything else is "other" and only offered when
   * "Include unflagged calls" is ticked.
   */
  function classify(row, known) {
    var a = api();
    var exclude = a.buildExcludeSet(row);
    var advertised = a.ipList(row.media_ip, exclude);
    var advSet = {};
    advertised.forEach(function (ip) { advSet[ip] = true; });
    var actualExtra = a.ipList(row.actual_ip, exclude).filter(function (ip) { return !advSet[ip]; });
    var flags = String(row.quality_flags || '').split(',').map(function (f) { return f.trim(); });

    var vendors = distinct(advertised.concat(actualExtra).map(function (ip) {
      return knownVendorOf(ip, known);
    }));

    var cat;
    if (vendors.length)                                                   cat = 'known_fas';
    else if (actualExtra.length || flags.indexOf('media_ip_mismatch') >= 0) cat = 'media_ip_mismatch';
    else if (flags.indexOf('one_way_audio') >= 0)                         cat = 'one_way_audio';
    else if (flags.indexOf('manual') >= 0)                                cat = 'manual';
    else                                                                  cat = 'other';

    return { cat: cat, advertised: advertised, actualExtra: actualExtra, vendors: vendors };
  }

  /**
   * Who actually sent the media, by network name for the prose: ISP/org from
   * ip-api, else the media IP label. '' when nothing is known about the IP.
   */
  function sourceName(ip) {
    var intel = ipIntel[ip];
    return (intel && (intel.isp || intel.org)) || prose(api().lookupLabel(ip)) || '';
  }

  /**
   * Which mismatch section an IP goes in: its media IP label when it has one
   * (that's the operator's own judgment -- ip-api calls some Vultr space
   * "The Constant Company" and some "Choopa"), else its ISP/org.
   */
  function groupKey(ip) {
    return prose(api().lookupLabel(ip)) || sourceName(ip) || '(unidentified)';
  }

  /** The value that occurs most often (first seen wins ties). */
  function mostCommon(arr) {
    var counts = {}, best = '';
    arr.forEach(function (v) {
      if (!v) return;
      counts[v] = (counts[v] || 0) + 1;
      if (!best || counts[v] > counts[best]) best = v;
    });
    return best;
  }

  /**
   * How to describe a vendor's IPs in prose without overgeneralizing: a lone
   * IP is named as itself, and a range is only claimed when 2+ distinct IPs
   * fall in it (the label's CIDR, else the /24).
   */
  function sourcePhrase(name, ips) {
    if (!ips.length) return '[unknown source]';
    var noun = (name || 'unidentified') + ' IP';
    // Not 'u': "a Udasha", "a US Cellular".
    var article = /^[aeio]/i.test(noun) ? 'an ' : 'a ';
    if (ips.length === 1) return article + noun + ' (' + ips[0] + ')';
    var ranges = distinct(ips.map(rangeOf));
    if (ranges.length === 1) return article + noun + ' from the ' + ranges[0] + ' range';
    return 'one of these ' + noun.replace(/^the /i, '') + 's (' + joinList(ips) + ')';
  }

  /** Same rule as sourcePhrase(), bare: "1.2.3.4", "1.2.3.0/24" or "1.2.3.4, 5.6.7.8". */
  function sourceWhere(ips) {
    if (!ips.length) return '[unknown IP]';
    if (ips.length === 1) return ips[0];
    var ranges = distinct(ips.map(rangeOf));
    return ranges.length === 1 ? ranges[0] : ips.join(', ');
  }

  function rangeOf(ip) {
    var key = api().lookupLabelKey(ip);
    return (key && key.indexOf('/') !== -1) ? key : slash24(ip);
  }

  function buildSections(chosen) {
    var byCat = {};
    chosen.forEach(function (c) { (byCat[c.info.cat] = byCat[c.info.cat] || []).push(c); });

    var sections = [];
    SECTION_ORDER.forEach(function (cat) {
      var list = byCat[cat];
      if (!list) return;
      if (cat !== 'media_ip_mismatch') {
        sections.push({ cat: cat, calls: list });
        return;
      }
      var groups = {}, order = [];
      list.forEach(function (c) {
        var key = c.info.actualExtra.length ? groupKey(c.info.actualExtra[0]) : '(unknown source)';
        if (!groups[key]) { groups[key] = []; order.push(key); }
        groups[key].push(c);
      });
      order.sort(function (x, y) { return groups[y].length - groups[x].length; });
      order.forEach(function (key) { sections.push({ cat: cat, vendor: key, calls: groups[key] }); });
    });

    sections.forEach(function (sec) {
      sec.calls.sort(function (x, y) {
        return fmtTime(y.row.call_start_time).localeCompare(fmtTime(x.row.call_start_time));
      });
    });
    return sections;
  }

  function sectionContext(sec) {
    var actual = [];
    sec.calls.forEach(function (c) { actual = actual.concat(c.info.actualExtra); });
    actual = distinct(actual);
    var vendors = [];
    sec.calls.forEach(function (c) { vendors = vendors.concat(c.info.vendors); });
    // A label can span networks ip-api names differently, so name the
    // section after the most common one rather than listing them all.
    var name = mostCommon(actual.map(sourceName));
    return {
      call_count:    String(sec.calls.length),
      vendors:       joinList(distinct(vendors.map(prose))),
      // No actual RTP IP recorded (flag came from dsip_lcr_carrier_quality
      // only) -- leave an obvious gap to fill in rather than blank prose.
      actual_source: sourcePhrase(name, actual),
      actual_org:    name || '[unknown org]',
      actual_ips:    joinList(actual) || '[unknown IP]',
      actual_where:  sourceWhere(actual),
      actual_label:  joinList(distinct(actual.map(function (ip) { return prose(api().lookupLabel(ip)); })))
    };
  }

  function emailContext(chosen) {
    var carrier = $('#fasCarrierName').val().trim() || '{carrier}';
    var counts = {}, latest = {};
    chosen.forEach(function (c) {
      var dst = tn(c.row.dst_username);
      var t = fmtTime(c.row.call_start_time);
      counts[dst] = (counts[dst] || 0) + 1;
      if (!latest[dst] || t > latest[dst]) latest[dst] = t;
    });
    var dsts = Object.keys(counts).sort(function (x, y) {
      return (counts[y] - counts[x]) || latest[y].localeCompare(latest[x]);
    });
    var allWireless = chosen.length > 0 && chosen.every(function (c) {
      return /WIRELESS|PCS|CELLULAR|MOBIL/i.test(rcptCarrier(c.row));
    });
    var kind = allWireless ? 'wireless' : '';
    return {
      carrier:                carrier,
      top_destination:        dsts[0] || '',
      destination_kind:       kind,
      and_other_destinations: dsts.length > 1 ? ' and other ' + (kind ? kind + ' ' : '') + 'destinations' : '',
      call_count:             String(chosen.length)
    };
  }

  // -------------------------------------------------------------------------
  // Rendering
  // -------------------------------------------------------------------------

  function paragraphsHtml(text) {
    return String(text).split(/\n{2,}/).map(function (p) {
      return p.trim() ? '<p>' + esc(p).replace(/\n/g, '<br>') + '</p>' : '';
    }).join('');
  }

  function mediaCellHtml(info) {
    var html = info.advertised.map(function (ip) { return esc(labeled(ip)); }).join('<br>');
    if (info.actualExtra.length) {
      html += (html ? ' ' : '') + 'Actual: ' + esc(info.actualExtra.map(labeled).join(', '));
    }
    return html;
  }

  function recordingCellHtml(callId) {
    var url = recordingUrlCache[callId];
    if (!url) return '';
    // Plain href, not a button/JS handler -- this HTML gets pasted into a mail
    // client, where nothing but a bare link survives. The URL itself already
    // carries everything needed to play the file (see getCallRecordingsBatch).
    return '<a href="' + esc(url) + '">&#9835; Recording</a>';
  }

  function callTableHtml(list) {
    var td = 'style="border:1px solid #bbb;padding:3px 6px;vertical-align:top;"';
    var head = '<tr>' + TABLE_HEADERS.map(function (h) {
      return '<th ' + td.replace('vertical-align:top;', 'background:#eee;text-align:left;') + '>' + h + '</th>';
    }).join('') + '</tr>';
    var body = list.map(function (c) {
      var r = c.row;
      return '<tr>' + [
        esc(fmtTime(r.call_start_time)), esc(r.call_duration), esc(r.sip_code), esc(r.call_direction),
        esc(tn(r.src_username)), esc(tn(r.dst_username)), esc(tn(r.lrn)), esc(rcptCarrier(r)), mediaCellHtml(c.info),
        recordingCellHtml(r.call_id)
      ].map(function (v) { return '<td ' + td + '>' + v + '</td>'; }).join('') + '</tr>';
    }).join('');
    return '<table style="border-collapse:collapse;font-size:12px;margin:6px 0 14px;">' + head + body + '</table>';
  }

  /**
   * Resolve presigned recording URLs for whichever of these call_ids aren't
   * already in recordingUrlCache, then invoke cb(). Calls with no recording
   * get cached as null so they're never re-fetched. Safe to call every time
   * generate() runs -- after the first pass for a given selection, every
   * call_id is already cached and this is a no-op.
   */
  function fetchRecordingUrls(callIds, cb) {
    var missing = distinct(callIds.filter(function (id) {
      return id && !(id in recordingUrlCache);
    }));
    if (!missing.length) { cb(); return; }
    $.ajax({
      url: RECORDINGS_BATCH_BASE,
      type: 'POST',
      contentType: 'application/json',
      data: JSON.stringify({ call_ids: missing }),
      success: function (resp) {
        var data = (resp && resp.data) || {};
        missing.forEach(function (id) { recordingUrlCache[id] = data[id] || null; });
        cb();
      },
      error: function () {
        // Don't block the email on a failed lookup -- just leave these
        // uncached so the row renders without a recording link this time.
        missing.forEach(function (id) { recordingUrlCache[id] = null; });
        cb();
      }
    });
  }

  function chosenCalls() {
    return calls.filter(function (c) { return selected[c.row.call_id]; });
  }

  function generate() {
    if (!templates) return;
    var chosen = chosenCalls();
    var ctx = emailContext(chosen);
    $('#fasSubject').val(fill(templates.subject, ctx));

    if (!chosen.length) {
      $('#fasBody').html('<p class="text-muted">No calls selected.</p>');
      return;
    }

    // Render now with whatever's already cached (instant on every re-generate
    // after the first), then backfill any uncached call_ids and re-render once
    // they resolve. recordingCellHtml() just renders blank for an uncached
    // call_id, so this never blocks or shows a loading state -- the recording
    // links simply appear a moment after the rest of the email does.
    var callIds = chosen.map(function (c) { return c.row.call_id; });
    var hadUncached = callIds.some(function (id) { return id && !(id in recordingUrlCache); });
    if (hadUncached) {
      fetchRecordingUrls(callIds, function () {
        // Only chosenCalls()/templates could have changed underneath this
        // async callback if the user kept clicking -- re-run generate() itself
        // rather than re-rendering with now-stale `chosen`/`ctx`.
        generate();
      });
    }

    var html = paragraphsHtml(fill(templates.intro, ctx));
    var mismatchSeen = 0;
    buildSections(chosen).forEach(function (sec, i) {
      var sctx = $.extend({}, ctx, sectionContext(sec), { also: i ? 'also ' : '' });
      // The full media IP mismatch explanation only once; each further
      // vendor gets the short follow-up line instead of a repeat.
      var key = 'section_' + sec.cat;
      if (sec.cat === 'media_ip_mismatch') {
        if (mismatchSeen === 1) html += paragraphsHtml(fill(templates.section_media_ip_mismatch_more_intro, sctx));
        if (mismatchSeen) key += '_more';
        mismatchSeen++;
      }
      html += paragraphsHtml(fill(templates[key], sctx));
      if (i === 0 && String(templates.pitch || '').trim()) html += paragraphsHtml(fill(templates.pitch, ctx));
      html += callTableHtml(sec.calls);
    });
    html += paragraphsHtml(fill(templates.signature, ctx));
    $('#fasBody').html(html);
  }

  function renderCallList() {
    var $tb = $('#fasCallsTable tbody').empty();
    var showOther = $('#fasIncludeUnflagged').is(':checked');
    var visible = calls.filter(function (c) { return showOther || c.info.cat !== 'other'; });

    if (!visible.length) {
      $tb.append('<tr><td colspan="7" class="text-center text-muted">' +
        (calls.length ? 'No media IP mismatch, one-way audio, manually flagged or known-FAS calls in this set.'
                      : 'No calls loaded &mdash; pick an endpoint group and load the grid first.') +
        '</td></tr>');
    }
    visible.forEach(function (c) {
      var b = SECTION_BADGE[c.info.cat];
      var label = c.info.cat === 'media_ip_mismatch' && c.info.actualExtra.length
        ? b[1] + ': ' + groupKey(c.info.actualExtra[0])
        : c.info.cat === 'known_fas' ? b[1] + ': ' + c.info.vendors.join(', ') : b[1];
      $tb.append(
        $('<tr>').append(
          $('<td>').append($('<input>', { type: 'checkbox', 'class': 'form-check-input fas-call-cb' })
            .prop('checked', !!selected[c.row.call_id]).data('call-id', c.row.call_id)),
          $('<td>').text(fmtTime(c.row.call_start_time)),
          $('<td>').text(c.row.call_duration),
          $('<td>').text(tn(c.row.dst_username)),
          $('<td>').text(rcptCarrier(c.row)),
          $('<td>').html(mediaCellHtml(c.info)),
          $('<td>').html('<span class="badge text-bg-' + b[0] + '">' + esc(label) + '</span>')
        )
      );
    });
    // Hidden "other" rows must not stay selected behind the user's back.
    if (!showOther) calls.forEach(function (c) { if (c.info.cat === 'other') selected[c.row.call_id] = false; });
    $('#fasSelectAll').prop('checked', visible.length > 0 && visible.every(function (c) { return selected[c.row.call_id]; }));
  }

  var rawRows = [];   // rows as fetched, re-classified when the known FAS vendor list changes

  /** Needs ipIntel already filled in for the actual-media IPs (see fetchIntel()). */
  function classifyAll() {
    var known = knownFasVendors();
    calls = rawRows.filter(function (r) { return r.call_id; }).map(function (row) {
      return { row: row, info: classify(row, known) };
    });
    selected = {};
    calls.forEach(function (c) { selected[c.row.call_id] = c.info.cat !== 'other'; });
  }

  /**
   * Either the rows already on screen, or every row matching the grid's
   * current filters/search/date range -- the grid's own last request, re-run
   * from the first row with a bigger page.
   */
  function loadCalls(callback) {
    var req = api().lastRequest();
    if ($('#fasScope').val() === 'page' || !req) {
      rawRows = api().currentRows();
      callback();
      return;
    }
    $('#fasCallsTable tbody').html('<tr><td colspan="7" class="text-center text-muted">Loading calls&hellip;</td></tr>');
    $.ajax({
      type: 'GET',
      url: req.url,
      data: $.extend({}, req.params, { start: 0, length: MAX_CALLS }),
      dataType: 'json',
      success: function (resp) {
        rawRows = resp.data || [];
        if ((resp.filtered_rows || 0) > MAX_CALLS) {
          status('The grid matches ' + resp.filtered_rows + ' calls; only the newest ' + MAX_CALLS +
                 ' are listed. Narrow the grid filters to reach older ones.', true);
        }
      },
      error: function (xhr) {
        rawRows = api().currentRows();
        status('Could not load all filtered calls (' + ajaxError(xhr) + ') -- showing the current page only.', true);
      },
      complete: callback
    });
  }

  function reload() {
    loadCalls(function () {
      fetchIntel(function () { classifyAll(); renderCallList(); generate(); });
    });
  }

  /** ISP/org for the actual-media IPs: vendor grouping, known FAS matching, {actual_org}. */
  function fetchIntel(callback) {
    var a = api(), need = {};
    rawRows.forEach(function (row) {
      a.ipList(row.actual_ip, a.buildExcludeSet(row)).forEach(function (ip) {
        if (!ipIntel.hasOwnProperty(ip)) need[ip] = true;
      });
    });
    var ips = Object.keys(need);
    if (!ips.length) { callback(); return; }
    $.ajax({
      type: 'GET',
      url: api().ipIntelBase,
      data: { ips: ips.join(',') },
      dataType: 'json',
      success: function (resp) {
        ips.forEach(function (ip) { ipIntel[ip] = (resp.data || {})[ip] || null; });
      },
      error: function (xhr) {
        ips.forEach(function (ip) { ipIntel[ip] = null; });
        status('IP lookup failed (' + ajaxError(xhr) + ') -- vendor names fall back to labels / ranges.', true);
      },
      complete: callback
    });
  }

  // -------------------------------------------------------------------------
  // Templates + contacts
  // -------------------------------------------------------------------------

  function loadTemplates(callback) {
    $.ajax({
      type: 'GET', url: BASE + '/templates', dataType: 'json',
      success: function (resp) {
        templates = resp.data;
        defaults = resp.defaults;
        renderTemplateFields(templates);
        callback();
      },
      error: function (xhr) { status('Could not load templates: ' + ajaxError(xhr), true); }
    });
  }

  function renderTemplateFields(values) {
    var $f = $('#fasTemplateFields').empty();
    TEMPLATE_FIELDS.forEach(function (f) {
      $f.append(
        $('<div class="form-group">').append(
          $('<label>', { 'for': 'fasTpl_' + f[0], 'class': 'form-label' }).text(f[1]),
          $('<textarea>', { 'class': 'form-control', id: 'fasTpl_' + f[0], rows: f[2] }).val(values[f[0]] || '')
        )
      );
    });
  }

  function saveTemplates() {
    var body = {};
    TEMPLATE_FIELDS.forEach(function (f) { body[f[0]] = $('#fasTpl_' + f[0]).val(); });
    $.ajax({
      type: 'PUT', url: BASE + '/templates', contentType: 'application/json', dataType: 'json',
      data: JSON.stringify(body),
      success: function () {
        templates = body;
        classifyAll();        // known FAS vendor list may have changed
        renderCallList();
        generate();
        status('Templates saved.');
      },
      error: function (xhr) { status('Could not save templates: ' + ajaxError(xhr), true); }
    });
  }

  function loadContacts() {
    $.ajax({
      type: 'GET', url: BASE + '/contacts', dataType: 'json',
      success: function (resp) {
        contacts = resp.data || [];
        var $dl = $('#fasContactsList').empty();
        contacts.forEach(function (c) { $dl.append($('<option>').val(c.name)); });
      }
    });
  }

  function findContact(name) {
    name = String(name || '').trim().toLowerCase();
    for (var i = 0; i < contacts.length; i++) {
      if (contacts[i].name.toLowerCase() === name) return contacts[i];
    }
    return null;
  }

  /** Remember the carrier + To address once the user actually uses them. */
  function saveContact() {
    var name = $('#fasCarrierName').val().trim();
    var email = $('#fasCarrierEmail').val().trim();
    if (!name) return;
    var existing = findContact(name);
    if (existing && existing.email === email && contacts[0] === existing) return;
    $.ajax({
      type: 'POST', url: BASE + '/contacts', contentType: 'application/json', dataType: 'json',
      data: JSON.stringify({ name: name, email: email }),
      success: loadContacts
    });
  }

  // -------------------------------------------------------------------------
  // Output
  // -------------------------------------------------------------------------

  function copyBody(done) {
    var el = document.getElementById('fasBody');
    var html = '<html><body>' + el.innerHTML + '</body></html>';
    var plain = el.innerText;
    var ok = function () { saveContact(); if (done) done(); else status('Body copied -- paste it into your email.'); };

    if (window.ClipboardItem && navigator.clipboard && navigator.clipboard.write) {
      navigator.clipboard.write([new window.ClipboardItem({
        'text/html':  new Blob([html],  { type: 'text/html' }),
        'text/plain': new Blob([plain], { type: 'text/plain' })
      })]).then(ok, function () { legacyCopy(el) ? ok() : status('Copy failed -- select the body and copy it manually.', true); });
    } else if (legacyCopy(el)) {
      ok();
    } else {
      status('Copy failed -- select the body and copy it manually.', true);
    }
  }

  /** execCommand fallback for non-secure (http) origins, where navigator.clipboard is unavailable. */
  function legacyCopy(el) {
    var range = document.createRange();
    range.selectNodeContents(el);
    var sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    sel.removeAllRanges();
    return ok;
  }

  /**
   * mailto: can't carry an HTML body (and long bodies get truncated), so the
   * body goes to the clipboard and the mail client just gets To + Subject.
   */
  function openMailto() {
    var to = ($('#fasCarrierEmail').val().match(/[^\s<>,;"]+@[^\s<>,;"]+/g) || []).join(',');
    var url = 'mailto:' + to + '?subject=' + encodeURIComponent($('#fasSubject').val());
    copyBody(function () {
      status('Body copied -- paste it into the new message.');
      window.location.href = url;
    });
  }

  // -------------------------------------------------------------------------
  // Wiring
  // -------------------------------------------------------------------------

  function open() {
    if (!api()) { alert('Carrier Records page is not ready yet.'); return; }
    status('');
    $modal.modal('show');
    if (templates) reload(); else loadTemplates(reload);
    loadContacts();
  }

  $(function () {
    $modal  = $('#fasEmailModal');
    $status = $('#fasStatus');
    if (!$modal.length) return;

    $('#fasPlaceholderHelp').html(FAS_PLACEHOLDERS.map(function (p) { return '<code>' + p + '</code>'; }).join(' '));

    $('#fasEmailBtn').on('click', open);

    $('#fasCarrierName').on('input change', function () {
      var c = findContact($(this).val());
      if (c) $('#fasCarrierEmail').val(c.email);
      generate();
    });

    $('#fasIncludeUnflagged').on('change', function () { renderCallList(); generate(); });
    $('#fasScope').on('change', function () { status(''); reload(); });

    $('#fasCallsTable').on('change', '.fas-call-cb', function () {
      selected[$(this).data('call-id')] = this.checked;
      generate();
    });
    $('#fasSelectAll').on('change', function () {
      var on = this.checked;
      $('#fasCallsTable .fas-call-cb').each(function () {
        this.checked = on;
        selected[$(this).data('call-id')] = on;
      });
      generate();
    });

    $('#fasRegenerateBtn').on('click', function () { generate(); status(''); });
    $('#fasCopyBtn').on('click', function () { copyBody(); });
    $('#fasMailtoBtn').on('click', openMailto);

    $('#fasToggleTemplatesBtn').on('click', function () { $('#fasTemplatesPanel').slideToggle(150); });
    $('#fasSaveTemplatesBtn').on('click', saveTemplates);
    $('#fasResetTemplatesBtn').on('click', function () {
      if (defaults) renderTemplateFields(defaults);
      status('Fields reset to the built-in defaults -- click Save templates to keep them.');
    });

    $('#fasDeleteContactBtn').on('click', function () {
      var name = $('#fasCarrierName').val().trim();
      if (!name || !findContact(name)) { status('That carrier is not in the address book.'); return; }
      if (!confirm('Remove "' + name + '" from the FAS email address book?')) return;
      $.ajax({
        type: 'DELETE', url: BASE + '/contacts/' + encodeURIComponent(name), dataType: 'json',
        success: function () { loadContacts(); status('Removed ' + name + '.'); },
        error: function (xhr) { status('Could not remove contact: ' + ajaxError(xhr), true); }
      });
    });
  });

})(window, document);
