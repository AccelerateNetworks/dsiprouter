;(function (window, document) {
  'use strict';

  if (typeof API_BASE_URL === "undefined") {
    throw new Error("API_BASE_URL is required and is not defined");
  }
  if (typeof delayedCallback === "undefined") {
    throw new Error("delayedCallback() is required and is not defined");
  }

  // Base URL for the label endpoints (session-auth, not the Bearer API)
  var LABEL_BASE = window.location.origin + '/enhanced-cdrs/media-labels';

  // Deduplicating CDR endpoint (session-auth) — prefers completed records over 0-duration ACC rows
  var CDR_BASE = window.location.origin + '/enhanced-cdrs/api/cdrs/';

  // LRN → carrier lookup endpoint
  var LRN_CARRIER_BASE = window.location.origin + '/enhanced-cdrs/lrn-carrier';

  // IP → ASN/org/ISP/rDNS lookup endpoint (identifies who actually pulled a STIR/SHAKEN cert)
  var IP_INTEL_BASE = window.location.origin + '/enhanced-cdrs/ip-intel';

  // Per-call best-matching (destination-carrier) STIR/SHAKEN fetch, when one exists
  var SS_BEST_FETCH_BASE = window.location.origin + '/enhanced-cdrs/api/ss-best-fetch';

  // Base URL for the STIR/SHAKEN ASN override endpoints (session-auth, not the Bearer API)
  var ASN_OVERRIDE_BASE = window.location.origin + '/enhanced-cdrs/asn-overrides';

  // FusionPBX recording redirect (session-auth) -- generates a fresh presigned
  // Spaces URL per click, call_id appended by the renderer below
  var RECORDING_BASE = window.location.origin + '/enhanced-cdrs/api/recording/';

  // Column indices in the DataTable definition (0-based, counting hidden cols)
  var DST_GRP_COL       = 5;   // dst_gwgroupname
  var RCPT_CARRIER_COL  = 9;   // lrn_company (Recipient Carrier)
  var SRC_ADDR_COL      = 12;  // src_address (after rate_per_min + total_cost)
  var SS_COL            = 16;  // ss_fetched (STIR/SHAKEN)

  var epgroup_select  = $("#endpointgroups");
  var loading_spinner = $('#loading-spinner');
  var src_addr_toggle = $('#toggle_src_addr');
  var dst_grp_toggle  = $('#toggle_dst_grp');
  var cdr_table       = null;
  var mfOcn, mfRcpt, mfLabel, mfQflags, mfSipCode, mfSsIp, mfSsLabel;
  var _cdrFilterTimer = null;

  var QUALITY_FLAGS = [
    'early_disconnect', 'short_call', 'ring_then_503', 'one_way_audio',
    'media_truncated',
    'high_pdd', 'slow_183', 'slow_answer',
    'media_ip_mismatch', 'ringback_ip_mismatch', 'excessive_reinvite',
    'multiple_183', 'no_early_media', 'manual', 'bad_identity_info', 'sip_reason_warning',
    'no_cert_lookup', 'dest_not_verified',
    // FAS guard decisions (dsip_lcr_fas_guard_log)
    'fas_retried', 'fas_unverified', 'fas_redialed', 'fas_redial_leg',
    'fas_fake_ringback', 'fas_fake_voicemail', 'fas_media_source',
    // the guard had decisions on this call, but it ended 404/410/484/604: the number
    // does not exist, so no carrier verifier could have looked it up
    'number_invalid',
    // average MOS below 3.6 (rtpengine RTCP statistics)
    'low_mos'
  ];

  // IP → label lookup dict, populated on load and after every save/delete
  var mediaLabels = {};

  // IP → manual ASN override dict (bare IP or CIDR key), populated on load and
  // after every save/delete. Takes precedence over the auto-detected ipIntel
  // label on the STIR/SHAKEN badge.
  var asnOverrides = {};

  // npanxx (6-digit string) → TelcoData carrier info, fetched lazily per page
  var lrnCarriers = {};

  // IP (bare string) → ASN/org/ISP/rDNS info, fetched lazily per page for STIR/SHAKEN fetch IPs
  var ipIntel = {};

  // call_id → {fetch_ip, fetch_ua, fetch_at, carrier_family} or null (no destination-
  // carrier match found), fetched lazily per page. Display-only: overrides which
  // fetch the STIR/SHAKEN badge shows, never dsip_stirshaken_verification itself.
  var ssBestFetch = {};

  // IPs seen in CDR data – used to populate the datalist autocomplete
  var seenIPs = {};

  // STIR/SHAKEN cert-fetch IPs seen in CDR data – used to populate the ASN
  // override modal's datalist autocomplete
  var seenFetchIPs = {};

  // -------------------------------------------------------------------------
  // Label helpers
  // -------------------------------------------------------------------------

  function fetchLabels(callback) {
    $.ajax({
      type: 'GET',
      url: LABEL_BASE,
      dataType: 'json',
      success: function (resp) {
        mediaLabels = resp.data || {};
        if (typeof callback === 'function') callback();
      }
    });
  }

  function fetchAsnOverrides(callback) {
    $.ajax({
      type: 'GET',
      url: ASN_OVERRIDE_BASE,
      dataType: 'json',
      success: function (resp) {
        asnOverrides = resp.data || {};
        if (typeof callback === 'function') callback();
      }
    });
  }

  /**
   * Extract a bare IPv4 address from a field that may be "ip", "ip:port", or a hostname.
   * Returns null if no dotted-quad IP is found.
   */
  function extractIP(addr) {
    if (!addr) return null;
    var m = String(addr).match(/^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
    return m ? m[1] : null;
  }

  // -------------------------------------------------------------------------
  // LRN carrier helpers (TelcoData.us NPA-NXX lookup)
  // -------------------------------------------------------------------------

  /** Extract 6-digit NPA-NXX string from an E.164 LRN (e.g. "+12065550103" → "206601"). */
  function npanxxFromLrn(lrn) {
    if (!lrn) return null;
    var digits = String(lrn).replace(/\D/g, '');
    if (digits.length === 11 && digits[0] === '1') digits = digits.slice(1);
    return digits.length === 10 ? digits.slice(0, 6) : null;
  }

  /** Render a Recipient Carrier cell: company name + companytype badge. */
  function renderRcptCarrier(company, companytype) {
    if (!company) return '';
    return companytype
      ? company + ' <span class="badge text-bg-secondary" style="font-size:0.75em;vertical-align:middle;">'
        + companytype + '</span>'
      : company;
  }

  /**
   * After a DataTable page draw, collect NPA-NXX values not yet in the DB cache
   * (lrn_company absent) and not already in the AJAX cache, fetch them from the
   * backend (which will call TelcoData and persist to DB), then update the
   * Recipient Carrier cells in-place.
   * Most rows will already have lrn_company from the DB JOIN, so this only fires
   * for NPA-NXX codes encountered for the very first time.
   */
  function fetchLrnCarriersForPage() {
    if (!cdr_table) return;
    var uncached = {};
    cdr_table.rows({ page: 'current' }).data().each(function (row) {
      // Skip if already resolved (company found) OR already in DB cache (lrn_looked_up=true,
      // even if company is empty — prevents repeated TelcoData calls for invalid NPA-NXX codes)
      if (row.lrn_company || row.lrn_looked_up) return;
      var npanxx = npanxxFromLrn(row.lrn);
      if (npanxx && !lrnCarriers.hasOwnProperty(npanxx)) uncached[npanxx] = true;
    });
    var keys = Object.keys(uncached);
    if (!keys.length) return;

    $.ajax({
      type: 'GET',
      url: LRN_CARRIER_BASE,
      data: { npanxx: keys.join(',') },
      dataType: 'json',
      success: function (resp) {
        Object.keys(resp.data || {}).forEach(function (k) { lrnCarriers[k] = resp.data[k]; });
        keys.forEach(function (k) { if (!lrnCarriers.hasOwnProperty(k)) lrnCarriers[k] = null; });
        // Update Recipient Carrier cells in-place for newly-resolved NPA-NXX codes
        var changed = false;
        cdr_table.rows({ page: 'current' }).every(function () {
          var row = this.data();
          if (row.lrn_company) return;
          var npanxx = npanxxFromLrn(row.lrn);
          if (npanxx && lrnCarriers[npanxx]) {
            var info = lrnCarriers[npanxx];
            var node = cdr_table.cell(this.index(), RCPT_CARRIER_COL).node();
            if (node) { $(node).html(renderRcptCarrier(info.company, info.companytype)); changed = true; }
          }
        });
        // With scrollX, DataTables measures column widths once at render time.
        // These cells get wider *after* that (company name arriving async), so
        // without recalculating, the table's own scrollable width falls out of
        // sync with what's actually rendered -- content can spill past what the
        // horizontal scrollbar was sized for. columns.adjust() re-measures.
        if (changed) cdr_table.columns.adjust();
      },
      error: function (xhr, statusText, thrown) {
        console.error('[enhanced-cdrs] LRN carrier lookup failed for', keys, xhr.status, xhr.responseText || thrown);
        keys.forEach(function (k) { lrnCarriers[k] = null; });
      }
    });
  }

  /**
   * Build the STIR/SHAKEN column cell for a row. Shown without IP intel first
   * (badge + raw IP), then upgraded in-place once fetchIpIntelForPage() resolves
   * the ASN/org/rDNS for row.ss_fetch_ip -- that's what actually tells you whether
   * the recipient carrier itself (e.g. AS7018 AT&T) pulled the cert, versus a
   * third-party verification vendor or a cloud-hosted VS.
   */
  function renderSSBadge(row) {
    if (!row || !row.ss_signed) {
      return '<span class="badge text-bg-secondary" title="No rotated cert URL was signed for this call (predates the STIR/SHAKEN rotation prototype, or this leg never signs outbound)">n/a</span>';
    }
    if (!row.ss_fetched) {
      return '<span class="badge text-bg-warning" title="A rotated cert URL was signed for this call but no fetch was observed">not verified</span>';
    }
    var tip = 'Cert fetched';
    if (row.ss_fetch_delay_ms != null) tip += ' ' + row.ss_fetch_delay_ms + 'ms after signing';
    if (row.ss_fetch_count > 1) tip += ' (' + row.ss_fetch_count + ' fetches)';

    // When one of this call's fetches matches its destination carrier (see
    // getSSBestFetch / _CARRIER_FAMILY_KEYWORDS server-side), show that fetch
    // instead of the earliest-recorded one -- display only, row.ss_fetch_ip
    // and the underlying dsip_stirshaken_verification row are untouched.
    var best     = row.call_id ? ssBestFetch[row.call_id] : null;
    var ip       = (best && best.fetch_ip) || row.ss_fetch_ip || '';
    var override = ip ? lookupAsnOverride(ip) : null;
    var intel    = ip ? ipIntel[ip] : null;
    var label    = override || (intel && (intel.asn || intel.isp || intel.org)) || '';

    if (ip) tip += ' by ' + ip;
    if (best) tip += ' -- matched to destination carrier\'s own lookup';
    if (override) {
      tip += ' (manual ASN override: ' + override + ')';
    } else if (intel) {
      var tipBits = [];
      if (intel.org && intel.org !== label) tipBits.push(intel.org);
      if (intel.rdns) tipBits.push(intel.rdns);
      if (tipBits.length) tip += ' / ' + tipBits.join(' / ');
    }

    var ipHtml    = ip    ? ' <small class="text-muted">' + $('<span>').text(ip).html() + '</small>' : '';
    var labelHtml = label ? ' <small class="text-muted">(' + $('<span>').text(label).html() + ')</small>' : '';
    var matchHtml = best  ? ' <small class="text-muted" title="Matched to destination carrier">&#9733;</small>' : '';
    return '<span class="badge text-bg-success" title="' + $('<span>').text(tip).html() + '">verified</span>' + ipHtml + labelHtml + matchHtml;
  }

  /**
   * After a DataTable page draw, collect STIR/SHAKEN fetch IPs not yet resolved
   * to ASN/org/rDNS, fetch them in a batch, then update the STIR/SHAKEN cells
   * in-place. Mirrors fetchLrnCarriersForPage().
   */
  function fetchIpIntelForPage() {
    if (!cdr_table) return;
    var uncached = {};
    cdr_table.rows({ page: 'current' }).data().each(function (row) {
      var best = row.call_id ? ssBestFetch[row.call_id] : null;
      var ip = (best && best.fetch_ip) || row.ss_fetch_ip;
      if (ip && !ipIntel.hasOwnProperty(ip)) uncached[ip] = true;
    });
    var keys = Object.keys(uncached);
    if (!keys.length) return;

    $.ajax({
      type: 'GET',
      url: IP_INTEL_BASE,
      data: { ips: keys.join(',') },
      dataType: 'json',
      success: function (resp) {
        Object.keys(resp.data || {}).forEach(function (k) { ipIntel[k] = resp.data[k]; });
        keys.forEach(function (k) { if (!ipIntel.hasOwnProperty(k)) ipIntel[k] = null; });
        var changed = false;
        cdr_table.rows({ page: 'current' }).every(function () {
          var row = this.data();
          var best = row.call_id ? ssBestFetch[row.call_id] : null;
          var ip = (best && best.fetch_ip) || row.ss_fetch_ip;
          if (ip && ipIntel[ip]) {
            var node = cdr_table.cell(this.index(), SS_COL).node();
            if (node) { $(node).html(renderSSBadge(row)); changed = true; }
          }
        });
        // See matching comment in fetchLrnCarriersForPage(): the ASN/org label
        // widens this cell after DataTables already measured column widths.
        if (changed) cdr_table.columns.adjust();
      },
      error: function (xhr, statusText, thrown) {
        console.error('[enhanced-cdrs] IP intel lookup failed for', keys, xhr.status, xhr.responseText || thrown);
        keys.forEach(function (k) { ipIntel[k] = null; });
      }
    });
  }

  /**
   * After a DataTable page draw, collect call_ids for fetched STIR/SHAKEN calls
   * not yet checked for a fetch matching the destination carrier, look them up
   * in a batch, then update the STIR/SHAKEN cells in-place. Mirrors
   * fetchIpIntelForPage(). Display-only -- see getSSBestFetch server-side.
   */
  function fetchSSBestFetchForPage() {
    if (!cdr_table) return;
    var uncached = {};
    cdr_table.rows({ page: 'current' }).data().each(function (row) {
      if (row.ss_fetched && row.call_id && !ssBestFetch.hasOwnProperty(row.call_id)) {
        uncached[row.call_id] = true;
      }
    });
    var keys = Object.keys(uncached);
    if (!keys.length) return;

    $.ajax({
      type: 'GET',
      url: SS_BEST_FETCH_BASE,
      data: { call_ids: keys.join(',') },
      dataType: 'json',
      success: function (resp) {
        Object.keys(resp.data || {}).forEach(function (k) { ssBestFetch[k] = resp.data[k]; });
        keys.forEach(function (k) { if (!ssBestFetch.hasOwnProperty(k)) ssBestFetch[k] = null; });
        var changed = false;
        cdr_table.rows({ page: 'current' }).every(function () {
          var row = this.data();
          if (row.call_id && ssBestFetch[row.call_id]) {
            var node = cdr_table.cell(this.index(), SS_COL).node();
            if (node) { $(node).html(renderSSBadge(row)); changed = true; }
          }
        });
        if (changed) cdr_table.columns.adjust();
        // The matched fetch's IP may not have ASN/org info cached yet.
        fetchIpIntelForPage();
      },
      error: function (xhr, statusText, thrown) {
        console.error('[enhanced-cdrs] SS best-fetch lookup failed for', keys, xhr.status, xhr.responseText || thrown);
        keys.forEach(function (k) { ssBestFetch[k] = null; });
      }
    });
  }

  // -------------------------------------------------------------------------
  // STIR/SHAKEN hover waterfall: every signed branch + every individual cert
  // fetch for one call, laid out on a shared (log-scale) elapsed-time axis.
  // -------------------------------------------------------------------------

  var SS_DETAIL_BASE = window.location.origin + '/enhanced-cdrs/api/ss-detail/';
  var ssDetailCache = {};   // call_id -> {branches, fetches} or null (lookup failed)
  var ssHoverTimer = null;
  var SS_DOT_COLORS = ['#337ab7', '#5cb85c', '#f0ad4e', '#d9534f', '#5bc0de', '#9b59b6', '#e67e22', '#1abc9c'];

  function fmtElapsed(sec) {
    if (sec < 1) return Math.round(sec * 1000) + 'ms';
    if (sec < 60) return sec.toFixed(1) + 's';
    if (sec < 3600) return Math.floor(sec / 60) + 'm ' + Math.round(sec % 60) + 's';
    return (sec / 3600).toFixed(1) + 'h';
  }

  /** Log-scale position (0-100) along the waterfall track for one elapsed-seconds value. */
  function logPos(sec, maxSec) {
    if (maxSec <= 0) return 0;
    var pct = 100 * Math.log(sec + 1) / Math.log(maxSec + 1);
    return Math.max(0, Math.min(100, pct));
  }

  /**
   * Escape a string for safe use in EITHER HTML text content or a
   * double-quoted attribute value. fetch_ua in particular is an arbitrary,
   * unauthenticated string -- anyone on the internet can set it, just by
   * sending any User-Agent header when they GET the public cert URL -- so it
   * cannot go through the jQuery .text().html() trick used elsewhere in this
   * file for trusted/internal fields: that escapes &/</> but NOT quotes,
   * which is fine inside a text node but unsafe once spliced into
   * title="...", since an unescaped '"' lets attacker-controlled content
   * break out of the attribute and inject markup/handlers.
   */
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /** Display label for a fetching IP: manual ASN override, else cached intel, else the IP. */
  function ssFetcherLabel(ip) {
    var override = lookupAsnOverride(ip);
    var intel = ipIntel[ip];
    return { label: override || (intel && (intel.asn || intel.isp || intel.org)) || ip, override: !!override };
  }

  var SS_OUTCOME_BADGE = {
    answered: ['text-bg-success', 'answered'],
    redialed: ['text-bg-warning', 'answered, redialed'],
    failed:   ['text-bg-danger', 'failed'],
    unknown:  ['text-bg-secondary', 'in progress / unknown']
  };

  /**
   * One section per call attempt (signed branch): the carrier tried, when it
   * was signed, how it ended, then who fetched that attempt's cert, grouped
   * by fetching IP with the first fetch's delay since that attempt's own
   * signing and a fetch count. Swatch colours match the timeline dots.
   */
  function buildAttemptsHtml(attempts, ipColor) {
    return attempts.map(function (a) {
      var badge = SS_OUTCOME_BADGE[a.outcome] || SS_OUTCOME_BADGE.unknown;
      var when = (a.signed_at || '').replace(/^.*T/, '').replace(/\..*$/, '');
      var head = '<div class="ss-wf-att-head">' +
        '<strong>' + esc(a.carrier || ('gw ' + a.gw)) + '</strong>' +
        ' <span class="text-muted">' + esc(when) + '</span> ' +
        '<span class="badge ' + badge[0] + '"' + (a.reason ? ' title="' + esc(a.reason) + '"' : '') + '>' + esc(badge[1]) + '</span>' +
        '</div>';

      var order = [], byIp = {};
      (a.lookups || []).forEach(function (l) {
        if (!byIp.hasOwnProperty(l.fetch_ip)) { byIp[l.fetch_ip] = []; order.push(l.fetch_ip); }
        byIp[l.fetch_ip].push(l);
      });
      var rows = order.length ? order.map(function (ip) {
        var ls = byIp[ip];
        var who = ssFetcherLabel(ip);
        var first = Math.max(0, ls[0].delay_sec);
        var uas = ls.map(function (l) { return l.fetch_ua; }).filter(function (u, i, arr) { return u && arr.indexOf(u) === i; });
        var tip = ip + (uas.length ? ' (' + uas.join(', ') + ')' : '') + ' -- ' +
          ls.map(function (l) { return '+' + fmtElapsed(Math.max(0, l.delay_sec)); }).join(', ');
        return '<div class="ss-wf-legend-row" title="' + esc(tip) + '">' +
          '<span class="ss-wf-swatch" style="background:' + (ipColor[ip] || '#999') + '"></span>' +
          esc(who.label) + (who.override ? ' <span class="text-muted ti ti-pencil" title="Manually labeled (ASN override)" style="font-size:0.85em;"></span>' : '') +
          ' <span class="text-muted">' + esc(fmtElapsed(first)) + (ls.length > 1 ? ' &times;' + ls.length : '') +
          (who.label !== ip ? ' &middot; ' + esc(ip) : '') + '</span>' +
          '</div>';
      }).join('') : '<div class="ss-wf-legend-row text-muted">not looked up</div>';

      return '<div class="ss-wf-att">' + head + rows + '</div>';
    }).join('');
  }

  /**
   * Resolve ASN/org labels for a detail's fetching IPs not yet in ipIntel,
   * then call done() (only when something new arrived) so an open popover
   * can be redrawn with names instead of bare IPs.
   */
  function fetchIpIntelForDetail(detail, done) {
    var want = {};
    (detail.fetches || []).forEach(function (f) {
      if (f.fetch_ip && !ipIntel.hasOwnProperty(f.fetch_ip)) want[f.fetch_ip] = true;
    });
    var keys = Object.keys(want);
    if (!keys.length) return;
    $.ajax({
      type: 'GET',
      url: IP_INTEL_BASE,
      data: { ips: keys.join(',') },
      dataType: 'json',
      success: function (resp) {
        Object.keys(resp.data || {}).forEach(function (k) { ipIntel[k] = resp.data[k]; });
        keys.forEach(function (k) { if (!ipIntel.hasOwnProperty(k)) ipIntel[k] = null; });
        done();
      },
      error: function () { keys.forEach(function (k) { ipIntel[k] = null; }); }
    });
  }

  /** Build the popover's inner HTML for one call's branches + fetches. */
  function buildWaterfallHtml(detail, pinned) {
    var branches = detail.branches || [];
    var fetches = detail.fetches || [];
    if (!branches.length) return '<div class="text-muted">No STIR/SHAKEN data for this call.</div>';

    var maxSec = 0;
    branches.forEach(function (b) { if (b.elapsed_sec > maxSec) maxSec = b.elapsed_sec; });
    fetches.forEach(function (f) { if (f.elapsed_sec > maxSec) maxSec = f.elapsed_sec; });

    // Assign a stable color per distinct fetching IP, in order of first appearance.
    var ipColor = {}, colorIdx = 0;
    fetches.forEach(function (f) {
      if (!ipColor.hasOwnProperty(f.fetch_ip)) {
        ipColor[f.fetch_ip] = SS_DOT_COLORS[colorIdx % SS_DOT_COLORS.length];
        colorIdx++;
      }
    });

    var TRACK_H = 34;
    var marks = [];

    branches.forEach(function (b) {
      var left = logPos(b.elapsed_sec, maxSec);
      var tip = 'Signed at +' + fmtElapsed(b.elapsed_sec) + ' — gw ' + b.gw + ' → ' + b.dest_tn;
      marks.push(
        '<div class="ss-wf-sign" style="left:' + left + '%" title="' + esc(tip) + '"></div>'
      );
    });
    fetches.forEach(function (f) {
      var left = logPos(f.elapsed_sec, maxSec);
      var color = ipColor[f.fetch_ip];
      var override = lookupAsnOverride(f.fetch_ip);
      var intel = ipIntel[f.fetch_ip];
      var who = override || (intel && (intel.asn || intel.isp || intel.org)) || f.fetch_ip;
      var tip = '+' + fmtElapsed(f.elapsed_sec) + ' — ' + f.fetch_ip + (f.fetch_ua ? ' (' + f.fetch_ua + ')' : '')
        + (override ? ' — ' + who + ' (manual override)' : (intel ? ' — ' + who : ''));
      marks.push(
        '<div class="ss-wf-dot" style="left:' + left + '%;background:' + color + '" title="' + esc(tip) + '"></div>'
      );
    });

    // A handful of reference gridlines, only the ones that fall within range.
    var refs = [
      [0, '0'], [1, '1s'], [10, '10s'], [60, '1m'], [600, '10m'], [3600, '1h'], [14400, '4h']
    ].filter(function (r) { return r[0] <= maxSec * 1.05; });
    var grid = refs.map(function (r) {
      return '<div class="ss-wf-tick" style="left:' + logPos(r[0], maxSec) + '%">' +
        '<span>' + r[1] + '</span></div>';
    }).join('');

    var attempts = detail.attempts || [];
    var legend = attempts.length ? buildAttemptsHtml(attempts, ipColor) : Object.keys(ipColor).map(function (ip) {
      var override = lookupAsnOverride(ip);
      var intel = ipIntel[ip];
      var label = override || (intel && (intel.asn || intel.isp || intel.org)) || ip;
      var count = fetches.filter(function (f) { return f.fetch_ip === ip; }).length;
      return '<div class="ss-wf-legend-row">' +
        '<span class="ss-wf-swatch" style="background:' + ipColor[ip] + '"></span>' +
        esc(label) + (override ? ' <span class="text-muted ti ti-pencil" title="Manually labeled (ASN override) -- unrelated to whether this IP is associated with this call\'s destination carrier" style="font-size:0.85em;"></span>' : '') +
        ' <span class="text-muted">(' + esc(ip) + ', ' + count + (count === 1 ? ' fetch' : ' fetches') + ')</span>' +
        '</div>';
    }).join('');

    // pinned=true (click/tap) shows a close (x) button, since there's no
    // mouseleave to dismiss it on a touchscreen -- see initSSHoverWaterfall.
    var closeBtn = pinned ? '<span class="ss-wf-close" title="Close">&times;</span>' : '';

    return (
      '<div class="ss-waterfall' + (pinned ? ' ss-wf-pinned' : '') + '">' +
        closeBtn +
        '<div class="ss-wf-track" style="height:' + TRACK_H + 'px">' + marks.join('') + '</div>' +
        '<div class="ss-wf-grid">' + grid + '</div>' +
        '<div class="ss-wf-legend' + (attempts.length ? ' ss-wf-attempts' : '') + '">' + legend + '</div>' +
        '<div class="ss-wf-note text-muted">' + branches.length + (branches.length === 1 ? ' attempt' : ' attempts') +
          ', ' + fetches.length + (fetches.length === 1 ? ' fetch' : ' fetches') +
          ' — blue ticks = signed, dots = cert fetched (log-scale time axis)</div>' +
      '</div>'
    );
  }

  /** Bootstrap 5 popover instance on a cell, if one exists. */
  function ssPopoverOf($cell) {
    return ($cell && $cell.length) ? bootstrap.Popover.getInstance($cell[0]) : null;
  }

  // Bootstrap 5's popover sanitizer strips style/title attributes by default;
  // the waterfall positions/colours its marks with inline styles and labels
  // them with titles (all values escaped in buildWaterfallHtml()).
  var SS_POPOVER_ALLOWLIST = (function () {
    var list = $.extend(true, {}, bootstrap.Popover.Default.allowList);
    list['*'] = (list['*'] || []).concat(['style', 'title']);
    return list;
  })();

  function showSSPopover($cell, detail, pinned) {
    if (ssPopoverOf($cell)) $cell.popover('dispose');
    $cell.popover({
      html: true,
      trigger: 'manual',
      // Prefer opening to the left: the STIR/SHAKEN column is the table's
      // last column, so a popover centered/right of the cell routinely ran
      // off the right edge of the viewport. Bootstrap 5 (Popper) still flips
      // to the fallback placements if there's not enough room on the left
      // (e.g. a narrow/mobile viewport), and Popper keeps the calculation
      // bounded to the actual visible area (the viewport) by default.
      placement: 'left',
      fallbackPlacements: ['left', 'right', 'bottom', 'top'],
      container: 'body',
      allowList: SS_POPOVER_ALLOWLIST,
      // Custom template adds the ss-popover class to the root .popover
      // element, so CSS can widen just this popover (see enhanced_cdrs.html)
      // instead of loosening Bootstrap's 276px default for every popover.
      template: '<div class="popover ss-popover" role="tooltip"><div class="popover-arrow"></div>' +
        '<h3 class="popover-header"></h3><div class="popover-body"></div></div>',
      content: buildWaterfallHtml(detail, pinned)
    });
    $cell.popover('show');
    fetchIpIntelForDetail(detail, function () {
      var pop = ssPopoverOf($cell);
      if (pop && typeof pop.setContent === 'function') {
        pop.setContent({ '.popover-body': buildWaterfallHtml(detail, pinned) });
      }
    });
  }

  function closeSSPopover(callId) {
    var $cell = $('#cdrs').find('td.ss-cell[data-call-id="' + callId + '"]');
    if (ssPopoverOf($cell)) $cell.popover('dispose');
  }

  /**
   * Delegated hover/click handlers for the STIR/SHAKEN column: fetches (and
   * caches) the per-call detail on first interaction, then shows a waterfall
   * popover. Delegated from the table root so they survive DataTables
   * redraws without needing to be rebound in drawCallback.
   *
   * Two trigger paths, since touchscreens have no hover state at all:
   *  - mouseenter/mouseleave: desktop mouse preview, closes as soon as the
   *    pointer leaves the cell.
   *  - click/tap: "pins" the popover open (adds a close button) so it
   *    doesn't require holding the pointer in place, and works on touch.
   *    A pinned popover suppresses the hover path so the two don't fight;
   *    tapping the close button or anywhere outside dismisses it.
   */
  function initSSHoverWaterfall() {
    var pinnedCallId = null;
    // The cell currently showing a *hover* (non-pinned) popover, plus a
    // delayed-close timer for it. Moving the pointer from the cell straight
    // to the popover (which Bootstrap appends to <body>, outside the cell)
    // crosses a gap of regular page background in between -- without this,
    // the cell's mouseleave fired and destroyed the popover before the
    // pointer ever reached it, making the popover impossible to interact
    // with. Closing is delayed and cancelable from either side now: the
    // popover only actually closes once the pointer has left BOTH the cell
    // and the popover itself for the delay window.
    var ssHoverCell = null;
    var ssCloseTimer = null;

    function cancelSSClose() {
      clearTimeout(ssCloseTimer);
    }
    function scheduleSSClose() {
      clearTimeout(ssCloseTimer);
      ssCloseTimer = setTimeout(function () {
        if (ssPopoverOf(ssHoverCell)) ssHoverCell.popover('dispose');
        ssHoverCell = null;
      }, 300);
    }

    $('#cdrs').on('mouseenter', 'td.ss-cell', function () {
      if (pinnedCallId) return;
      var $cell = $(this);
      var callId = $cell.data('call-id');
      if (!callId) return;

      cancelSSClose();
      clearTimeout(ssHoverTimer);
      ssHoverTimer = setTimeout(function () {
        if (pinnedCallId || !$cell.is(':hover')) return;
        if (ssDetailCache.hasOwnProperty(callId)) {
          if (ssDetailCache[callId]) { showSSPopover($cell, ssDetailCache[callId], false); ssHoverCell = $cell; }
          return;
        }
        $.ajax({
          type: 'GET',
          url: SS_DETAIL_BASE + encodeURIComponent(callId),
          dataType: 'json',
          success: function (resp) {
            ssDetailCache[callId] = resp;
            if (!pinnedCallId && $cell.is(':hover')) { showSSPopover($cell, resp, false); ssHoverCell = $cell; }
          },
          error: function (xhr, statusText, thrown) {
            console.error('[enhanced-cdrs] SS detail lookup failed for call', callId, xhr.status, xhr.responseText || thrown);
            ssDetailCache[callId] = null;
          }
        });
      }, 200);
    });

    // Bound on document, delegated, because the popover element only exists
    // in the DOM (as a child of <body>) while shown, and is destroyed/recreated
    // by Bootstrap on every open rather than being a fixed element to bind to.
    $(document).on('mouseenter', '.popover.ss-popover', function () {
      if (!pinnedCallId) cancelSSClose();
    });
    $(document).on('mouseleave', '.popover.ss-popover', function () {
      if (!pinnedCallId) scheduleSSClose();
    });

    $('#cdrs').on('mouseleave', 'td.ss-cell', function () {
      if (pinnedCallId) return;
      clearTimeout(ssHoverTimer);
      scheduleSSClose();
    });

    $('#cdrs').on('click', 'td.ss-cell', function (e) {
      e.stopPropagation();
      var $cell = $(this);
      var callId = $cell.data('call-id');
      if (!callId) return;

      if (pinnedCallId === callId) {
        closeSSPopover(callId);
        pinnedCallId = null;
        return;
      }
      if (pinnedCallId) closeSSPopover(pinnedCallId);
      pinnedCallId = callId;

      var open = function (resp) { showSSPopover($cell, resp, true); };
      if (ssDetailCache.hasOwnProperty(callId)) {
        if (ssDetailCache[callId]) open(ssDetailCache[callId]);
        return;
      }
      $.ajax({
        type: 'GET',
        url: SS_DETAIL_BASE + encodeURIComponent(callId),
        dataType: 'json',
        success: function (resp) { ssDetailCache[callId] = resp; open(resp); },
        error: function (xhr, statusText, thrown) {
          console.error('[enhanced-cdrs] SS detail lookup failed for call', callId, xhr.status, xhr.responseText || thrown);
          ssDetailCache[callId] = null;
          pinnedCallId = null;
        }
      });
    });

    // Tapping the close button, or anywhere outside the pinned popover/cell,
    // dismisses it. Bound on document (not delegated from #cdrs) because
    // Bootstrap appends popover content to <body>, outside the table.
    $(document).on('click', function (e) {
      if (!pinnedCallId) return;
      var $t = $(e.target);
      if ($t.hasClass('ss-wf-close') || !$t.closest('.popover, td.ss-cell').length) {
        closeSSPopover(pinnedCallId);
        pinnedCallId = null;
      }
    });
  }

  /** Convert a dotted-quad IPv4 string to a 32-bit unsigned integer. */
  function ipToInt(ip) {
    return ip.split('.').reduce(function (acc, octet) {
      return (acc << 8) | parseInt(octet, 10);
    }, 0) >>> 0;
  }

  /**
   * Test whether a bare IPv4 address falls within a CIDR block.
   * @param {string} ip   Bare IPv4 address (e.g. "1.2.3.4")
   * @param {string} cidr CIDR string (e.g. "1.2.3.0/24") or bare IP
   */
  function ipInCidr(ip, cidr) {
    var parts  = cidr.split('/');
    var base   = parts[0];
    var prefix = parts.length > 1 ? parseInt(parts[1], 10) : 32;
    if (prefix === 0) return true;
    var mask = prefix === 32 ? 0xFFFFFFFF : (~(0xFFFFFFFF >>> prefix)) >>> 0;
    return (ipToInt(ip) & mask) === (ipToInt(base) & mask);
  }

  /**
   * Look up a value for a bare IPv4 address in an { ip-or-cidr: value } map.
   * Prefers exact key match; falls back to most-specific CIDR match.
   * Shared by media IP labels and STIR/SHAKEN ASN overrides.
   */
  function lookupInIpMap(map, ip) {
    if (map.hasOwnProperty(ip)) return map[ip];
    var best = null;
    var bestLen = -1;
    Object.keys(map).forEach(function (key) {
      if (key.indexOf('/') === -1) return;
      var prefix = parseInt(key.split('/')[1], 10);
      if (prefix > bestLen && ipInCidr(ip, key)) {
        best = map[key];
        bestLen = prefix;
      }
    });
    return best;
  }

  function lookupLabel(ip) {
    return lookupInIpMap(mediaLabels, ip);
  }

  /** The mediaLabels key (bare IP or CIDR) that lookupLabel() matched, or null. */
  function lookupLabelKey(ip) {
    if (mediaLabels.hasOwnProperty(ip)) return ip;
    var best = null;
    var bestLen = -1;
    Object.keys(mediaLabels).forEach(function (key) {
      if (key.indexOf('/') === -1) return;
      var prefix = parseInt(key.split('/')[1], 10);
      if (prefix > bestLen && ipInCidr(ip, key)) {
        best = key;
        bestLen = prefix;
      }
    });
    return best;
  }

  function lookupAsnOverride(ip) {
    return lookupInIpMap(asnOverrides, ip);
  }

  /**
   * Build the set of IPs to suppress in the Media IP column for a given row.
   * Excludes the SIP signaling source address and the destination address so
   * that only true carrier media endpoints remain.
   */
  function buildExcludeSet(row) {
    var exclude = {};
    var src = extractIP(row.src_address);
    var dst = extractIP(row.dst_address);
    if (src) exclude[src] = true;
    if (dst) exclude[dst] = true;
    return exclude;
  }

  /**
   * Render a media_ip value (possibly comma-separated) with label substitution
   * and optional IP exclusion.
   * @param {string}  data       Raw media_ip value from the API
   * @param {string}  type       DataTables render type ('display', 'filter', etc.)
   * @param {object}  excludeSet IPs to omit (plain IPv4 strings as keys)
   */
  function renderMediaIP(data, type, excludeSet) {
    if (!data) return '';
    excludeSet = excludeSet || {};
    var parts = String(data).split(',').map(function (ip) {
      ip = ip.trim();
      if (!ip || excludeSet[ip]) return null;
      if (type === 'display') {
        var lbl = lookupLabel(ip);
        return lbl
          ? lbl + ' <small class="text-muted">(' + ip + ')</small>'
          : ip;
      }
      return ip;
    }).filter(Boolean);

    return type === 'display' ? parts.join('<br>') : parts.join(', ');
  }

  /** Split a comma-separated IP field into a cleaned, exclude-filtered array. */
  function ipList(data, excludeSet) {
    if (!data) return [];
    excludeSet = excludeSet || {};
    return String(data).split(',').map(function (ip) {
      ip = ip.trim();
      return (ip && !excludeSet[ip]) ? ip : null;
    }).filter(Boolean);
  }

  /**
   * Render the Actual IP addendum for the Media IP column: the RTP source
   * IP dsiprouter actually observed, shown only when it's not already among
   * the carrier-advertised Media IP values (the common case is they match,
   * in which case showing it again would just be noise).
   */
  function renderActualIpBadge(row) {
    var exclude = buildExcludeSet(row);
    var mediaSet = {};
    ipList(row.media_ip, exclude).forEach(function (ip) { mediaSet[ip] = true; });
    var extra = ipList(row.actual_ip, exclude).filter(function (ip) { return !mediaSet[ip]; });
    if (!extra.length) return '';
    var text = extra.map(function (ip) {
      var lbl = lookupLabel(ip);
      return lbl ? lbl + ' (' + ip + ')' : ip;
    }).join(', ');
    return ' <span class="badge text-bg-warning" ' +
      'title="RTP was actually observed arriving from an IP the carrier didn\'t advertise as its Media IP">' +
      'Actual: ' + text + '</span>';
  }

  /** True when Actual IP has an address not present in Media IP for this row. */
  function hasIpMismatch(row) {
    var exclude = buildExcludeSet(row);
    var mediaSet = {};
    ipList(row.media_ip, exclude).forEach(function (ip) { mediaSet[ip] = true; });
    return ipList(row.actual_ip, exclude).some(function (ip) { return !mediaSet[ip]; });
  }

  // -------------------------------------------------------------------------
  // CDR DataTable
  // -------------------------------------------------------------------------

  function changeLoadingState(isLoading) {
    if (isLoading) loading_spinner.removeClass('d-none');
    else           loading_spinner.addClass('d-none');
  }

  var cdr_ajax_error_box = $('#cdr-ajax-error');

  function clearCdrAjaxError() {
    cdr_ajax_error_box.hide().text('');
  }

  /**
   * Surface the *actual* reason a CDR request failed instead of DataTables'
   * generic "Ajax error" banner (which gives no indication of status code,
   * server-side message, or even whether the response was JSON at all).
   * Shown in a visible alert box above the table and logged to the console
   * with the full response body for debugging.
   */
  function showCdrAjaxError(context, xhr, statusText, thrown) {
    var detail = '';
    if (xhr) {
      var body = xhr.responseText || '';
      var serverMsg = null;
      try {
        var parsed = JSON.parse(body);
        serverMsg = parsed && (parsed.error || parsed.msg);
      } catch (e) { /* not JSON -- fall through to raw body below */ }
      detail = 'HTTP ' + (xhr.status || '?') + (xhr.statusText ? ' ' + xhr.statusText : '');
      if (serverMsg) {
        detail += ': ' + serverMsg;
      } else if (body) {
        detail += ': ' + body.slice(0, 500);
      }
    } else {
      detail = [statusText, thrown].filter(Boolean).join(': ') || 'unknown error';
    }
    var msg = 'CDR request failed (' + context + ') -- ' + detail;
    console.error('[enhanced-cdrs]', msg, xhr);
    cdr_ajax_error_box.text(msg).show();
  }

  function getFilteredCdrIds() {
    var value = $('#cdrs').DataTable().columns({ search: 'applied' }).data()[0];
    return (value != ",") ? value : '';
  }

  function loadCDRDataTable(gwgroupid) {
    changeLoadingState(true);

    if ($.fn.dataTable.isDataTable('#cdrs')) {
      cdr_table.ajax.url(CDR_BASE + gwgroupid);
      cdr_table.ajax.reload();
    } else {
      cdr_table = $('#cdrs').DataTable({
        pagingType: 'full_numbers',
        processing: false,
        serverSide: true,
        retrieve: true,
        // scrollX lets DataTables measure/lay out columns at their natural
        // width and manage its own horizontal scroll region, instead of
        // autoWidth (the default) sizing columns to fit inside whatever
        // space table_layout.html's .table-responsive wrapper already has
        // at init time -- which is exactly backwards for a table with this
        // many columns: it squeezes every column (worst on the last couple,
        // Quality Flags/STIR-SHAKEN) to fit the visible width instead of
        // letting the table grow wider and scroll. .table-responsive stays
        // in the DOM (from the base template) but scrollX's own mechanism
        // is what actually needs to do the work here.
        scrollX: true,
        ajax: {
          url: CDR_BASE + gwgroupid,
          // POST, not GET: DataTables sends ~6 params per column plus every
          // checked multi-filter value, and nginx's HTTP/2 front end silently
          // resets any request whose URL passes ~13 KB -- the browser sees
          // status 0 ("HTTP ? error") and nothing is logged. A body has no
          // such limit.
          type: 'POST',
          data: function (d) {
            clearCdrAjaxError();
            d.nonCompletedCalls = true;
            d.dtfilter     = $('#cdr-filter-dtstart').val();
            d.dtfilter_end = $('#cdr-filter-dtend').val();
            var carr = $('#cdr-filter-carrier').val() || '';
            carr = carr.trim();
            if (carr) d.filter_carrier = carr;
            mfOcn.applyTo(d);
            mfRcpt.applyTo(d);
            mfLabel.applyTo(d);
            mfQflags.applyTo(d);
            mfSipCode.applyTo(d);
            mfSsIp.applyTo(d);
            mfSsLabel.applyTo(d);
            return d;
          },
          // DataTables treats a thrown/invalid dataFilter return as a hard
          // Ajax failure with no detail at all -- catch parse failures here
          // so a non-JSON response (proxy/error page, truncated body) shows
          // up through the same showCdrAjaxError() path as any other failure
          // instead of a silent console-only stack trace.
          dataFilter: function (data) {
            try {
              if (data) {
                var json = jQuery.parseJSON(data);
                json.recordsTotal    = json.total_rows;
                json.recordsFiltered = json.filtered_rows;

                // Collect unique media IPs and STIR/SHAKEN fetch IPs for the
                // datalist autocompletes
                (json.data || []).forEach(function (row) {
                  if (row.media_ip) {
                    row.media_ip.split(',').forEach(function (ip) {
                      ip = ip.trim();
                      if (ip) seenIPs[ip] = true;
                    });
                  }
                  if (row.ss_fetch_ip) seenFetchIPs[row.ss_fetch_ip] = true;
                });
                refreshSeenIpsList();
                refreshSeenFetchIpsList();
                renderUnlabeledIps();
                renderUnlabeledFetchIps();

                return JSON.stringify(json);
              }
              return JSON.stringify({ data: [], recordsTotal: 0, recordsFiltered: 0 });
            } catch (e) {
              showCdrAjaxError('parsing response', null, e.message, data ? String(data).slice(0, 500) : '(empty body)');
              return JSON.stringify({ data: [], recordsTotal: 0, recordsFiltered: 0 });
            }
          },
          error: function (xhr, statusText, thrown) {
            changeLoadingState(false);
            showCdrAjaxError('loading CDRs', xhr, statusText, thrown);
          }
        },
        columns: [
          // CDR ID omitted
          { data: 'call_start_time' },
          { data: 'call_duration' },
          {
            data: 'sip_code',
            className: 'text-center',
            width: '60px',
            render: function (data, type, row) {
              if (type !== 'display' || !data) return data || '';
              var code = parseInt(data, 10);
              var cls = code < 300 ? 'text-bg-success'
                      : code < 400 ? 'text-bg-info'
                      : code < 500 ? 'text-bg-warning'
                      : 'text-bg-danger';
              var tip = row.sip_reason ? ' title="' + $('<span>').text(row.sip_reason).html() + '"' : '';
              return '<span class="badge ' + cls + '"' + tip + '>' + data + '</span>';
            }
          },
          { data: 'call_direction' },
          { data: 'dst_gwgroupid', visible: false, searchable: false },
          // dst_gwgroupname: hidden by default (toggle ON = hidden)
          { data: 'dst_gwgroupname', visible: false },
          // src_gwgroupid / src_gwgroupname omitted
          { data: 'src_username' },
          { data: 'dst_username' },
          { data: 'lrn', className: 'text-dim-dark' },
          {
            data: 'lrn_company',
            render: function (data, type, row) {
              if (type !== 'display') return data || '';
              return renderRcptCarrier(
                (row && row.lrn_company)     ? row.lrn_company     : (data || ''),
                (row && row.lrn_companytype) ? row.lrn_companytype : ''
              );
            }
          },
          {
            data: 'rate_per_min',
            orderable: false,
            render: function (data, type) {
              if (data == null || data === '') return '';
              if (type !== 'display') return data;
              return '$' + parseFloat(data).toFixed(6) + '/min';
            }
          },
          {
            data: 'total_cost',
            orderable: false,
            render: function (data, type) {
              if (data == null || data === '') return '';
              if (type !== 'display') return data;
              return '$' + parseFloat(data).toFixed(4);
            }
          },
          // src_address: hidden by default (toggle ON = hidden)
          { data: 'src_address', visible: false },
          { data: 'lcr_carrier' },
          // call_id omitted
          {
            data: 'media_ip',
            orderable: false,
            render: function (data, type, row) {
              var html = renderMediaIP(data, type, buildExcludeSet(row));
              if (type === 'display') html += renderActualIpBadge(row);
              return html;
            },
            createdCell: function (td, cellData, rowData) {
              $(td).toggleClass('cdr-media-mismatch-cell', hasIpMismatch(rowData));
            }
          },
          {
            data: 'quality_flags',
            orderable: false,
            render: function (data, type, row) {
              if (type !== 'display') return data || '';
              // media quality measured by rtpengine for this call, when it had RTCP
              var mosHtml = '';
              if (row && row.mos) {
                var mcls = row.mos >= 4.0 ? 'success' : (row.mos >= 3.6 ? 'warning' : 'danger');
                var tip = 'Average MOS ' + row.mos
                  + (row.mos_min ? ', lowest ' + row.mos_min : '')
                  + (row.jitter_ms != null ? ', jitter ' + row.jitter_ms + ' ms' : '')
                  + (row.loss_pct != null ? ', loss ' + row.loss_pct + '%' : '')
                  + (row.rtt_ms != null ? ', round trip ' + row.rtt_ms + ' ms' : '');
                mosHtml = '<span class="badge text-bg-' + mcls + '" style="margin:1px;display:inline-block;" title="'
                  + tip + '">MOS ' + Number(row.mos).toFixed(1) + '</span> ';
              }
              if (!data) return mosHtml;
              var severity = {
                low_mos:           'danger',
                early_disconnect:  'danger',
                short_call:        'danger',
                ring_then_503:     'danger',
                one_way_audio:     'danger',
                media_truncated:   'danger',
                high_pdd:          'warning',
                slow_183:          'warning',
                slow_answer:       'warning',
                media_ip_mismatch: 'warning',
                ringback_ip_mismatch: 'warning',
                excessive_reinvite:'warning',
                multiple_183:      'info',
                no_early_media:    'info',
                manual:            'default',
                bad_identity_info: 'danger',
                sip_reason_warning: 'warning',
                // whitelisted STIR/SHAKEN route, cert not fetched within 60s
                no_cert_lookup:    'warning',
                // route whose destination carrier verifies >= 97% of calls; it
                // did not look this one up within 60s (anyone else may have)
                dest_not_verified: 'warning',
                // FAS guard: dropped and tried again before answer / went through
                // without the expected verifier / answered leg ended and redialed /
                // this leg replaced one / what the answered leg sounded like /
                // early media from a listed source
                fas_retried:        'warning',
                fas_unverified:     'warning',
                fas_redialed:       'danger',
                fas_redial_leg:     'info',
                fas_fake_ringback:  'danger',
                fas_fake_voicemail: 'danger',
                fas_media_source:   'warning',
                number_invalid:     'secondary'
              };
              return mosHtml + data.split(',').map(function (f) {
                f = f.trim();
                var cls = severity[f] || 'default';
                var label = f.replace(/_/g, ' ');
                if (cls === 'default') cls = 'secondary';
                return '<span class="badge text-bg-' + cls + '" style="margin:1px;display:inline-block;">' + label + '</span>';
              }).join(' ');
            }
          },
          {
            // Did the terminating carrier's server actually fetch our rotated
            // STIR/SHAKEN cert URL for this call, or did it just accept the
            // Identity header without verifying? See dsip_stirshaken_verification
            // (populated by /opt/dsiprouter/scripts/stirshaken_verification_ingest.py).
            data: 'ss_fetched',
            orderable: false,
            className: 'text-center',
            render: function (data, type, row) {
              if (type !== 'display') return data ? '1' : '0';
              return renderSSBadge(row);
            },
            createdCell: function (td, cellData, rowData) {
              // Tagged for the delegated hover handler (initSSHoverWaterfall) --
              // only worth a popover if a rotated cert was actually signed.
              if (rowData && rowData.ss_signed && rowData.call_id) {
                $(td).addClass('ss-cell').attr('data-call-id', rowData.call_id);
              }
            }
          },
          {
            // Linked only when fusionpbx_recording_match.py has resolved a
            // FusionPBX (pbx.example.net) recording for this call_id --
            // recording is opt-in per user/extension there and disclosed to
            // both parties, so most rows have nothing here. The link hits a
            // backend redirect to a short-lived presigned Spaces URL, generated
            // fresh on each click -- nothing is ever cached client-side.
            data: 'has_recording',
            orderable: false,
            searchable: false,
            className: 'text-center',
            render: function (data, type, row) {
              if (type !== 'display') return data ? '1' : '0';
              if (!data) return '';
              var url = RECORDING_BASE + encodeURIComponent(row.call_id);
              return '<a href="' + url + '" target="_blank" rel="noopener" title="Play FusionPBX recording">'
                   + '<i class="ti ti-headphones"></i></a>';
            }
          }
        ],
        order: [[0, 'desc']],
        pageLength: 100,
        drawCallback: function () {
          changeLoadingState(false);
          fetchLrnCarriersForPage();
          fetchIpIntelForPage();
          fetchSSBestFetchForPage();
          var gwid = epgroup_select.find('option:selected').val();
          var q    = cdr_table ? cdr_table.search() : '';
          loadFilterValues(gwid, q);
        }
      });

      // DataTables renders its filter box as a sibling of the <table>, inside
      // the auto-generated .dt-search wrapper (#cdrs_filter in DataTables
      // 1.x) -- not a descendant of #cdrs
      // itself, so a plain `#cdrs input[type="search"]` selector never
      // matches anything (this used to silently no-op every binding below,
      // and _applyCdrFilters() below hit the same bug: cdr_table.search()
      // called with the resulting `undefined` value runs in getter mode and
      // returns a plain string instead of the chainable API object, so
      // `.draw()` on that string threw -- Apply Filters never actually
      // requeried, and the loading spinner it had just shown was never
      // cleared since drawCallback was never reached).
      var searchbox = $('#cdrs_wrapper .dt-search input[type="search"]');
      searchbox.unbind();
      // Typing here no longer re-queries on its own -- see _applyCdrFilters().
      // Enter still submits immediately, as a shortcut for "just this one".
      searchbox.bind('input', function () { _markCdrFiltersPending(); });
      searchbox.on('keydown', function (e) {
        if (e.key === 'Enter' || e.keyCode === 13) {
          e.preventDefault();
          _applyCdrFilters();
        }
      });

      $('#cdrFilterApplyBtn').on('click', _applyCdrFilters);

      initSSHoverWaterfall();
    }
  }

  // -------------------------------------------------------------------------
  // Label modal
  // -------------------------------------------------------------------------

  function refreshSeenIpsList() {
    var dl = $('#seenIpsList').empty();
    // Only suggest IPs that don't already have a label -- an already-labeled
    // IP would just overwrite its own entry, so it's noise in the autocomplete.
    Object.keys(seenIPs).filter(function (ip) { return !lookupLabel(ip); }).sort().forEach(function (ip) {
      dl.append($('<option>').val(ip));
    });
  }

  function renderLabelsTable() {
    var tbody = $('#labelsTableBody').empty();
    var keys = Object.keys(mediaLabels).sort();

    if (keys.length === 0) {
      tbody.append('<tr id="labelsEmptyRow"><td colspan="2" class="text-center text-muted">No labels defined yet.</td></tr>');
      return;
    }

    // Group IPs by label
    var groups = {};
    keys.forEach(function (ip) {
      var lbl = mediaLabels[ip];
      if (!groups[lbl]) groups[lbl] = [];
      groups[lbl].push(ip);
    });

    Object.keys(groups).sort().forEach(function (lbl) {
      tbody.append(
        $('<tr>').append(
          $('<td>', { colspan: 2, style: 'font-weight: bold; background: var(--bs-tertiary-bg); padding: 4px 8px;' }).text(lbl)
        )
      );
      groups[lbl].sort().forEach(function (ip) {
        var row = $('<tr>')
          .append($('<td>').text(ip))
          .append(
            $('<td>').append(
              $('<button>', { 'class': 'btn btn-danger btn-sm', 'data-ip': ip })
                .html('<i class="ti ti-trash"></i>')
                .on('click', function () { deleteLabel(ip); })
            )
          );
        tbody.append(row);
      });
    });
  }

  /** IPs seen in CDR data (media_ip) that have no label yet -- lookupLabel()
   * handles CIDR-covered IPs too, so this only lists genuinely unlabeled ones. */
  function renderUnlabeledIps() {
    var $wrap = $('#unlabeledIpsWrap');
    var $list = $('#unlabeledIpsList').empty();
    var unlabeled = Object.keys(seenIPs).filter(function (ip) { return !lookupLabel(ip); }).sort();

    if (!unlabeled.length) { $wrap.hide(); return; }
    $wrap.show();

    unlabeled.forEach(function (ip) {
      $list.append(
        $('<button>', { type: 'button', 'class': 'btn btn-outline-secondary btn-sm', style: 'margin:0 4px 4px 0;' })
          .text(ip)
          .on('click', function () {
            $('#labelIpInput').val(ip).trigger('input');
            $('#labelNameInput').focus();
          })
      );
    });
  }

  function deleteLabel(ip) {
    $.ajax({
      type: 'DELETE',
      url: LABEL_BASE + '/' + encodeURIComponent(ip),
      success: function () {
        fetchLabels(function () {
          renderLabelsTable();
          renderUnlabeledIps();
          refreshSeenIpsList();
          _syncMfLabel();
          if (cdr_table) cdr_table.draw(false);
        });
      },
      error: function (xhr) {
        alert('Failed to delete label: ' + (xhr.responseJSON && xhr.responseJSON.error || xhr.statusText));
      }
    });
  }

  // -------------------------------------------------------------------------
  // STIR/SHAKEN ASN Override modal
  // -------------------------------------------------------------------------

  /** STIR/SHAKEN fetch IPs seen that have no ASN override yet. */
  function renderUnlabeledFetchIps() {
    var $wrap = $('#unlabeledFetchIpsWrap');
    var $list = $('#unlabeledFetchIpsList').empty();
    var unlabeled = Object.keys(seenFetchIPs).filter(function (ip) { return !lookupAsnOverride(ip); }).sort();

    if (!unlabeled.length) { $wrap.hide(); return; }
    $wrap.show();

    unlabeled.forEach(function (ip) {
      $list.append(
        $('<button>', { type: 'button', 'class': 'btn btn-outline-secondary btn-sm', style: 'margin:0 4px 4px 0;' })
          .text(ip)
          .on('click', function () {
            $('#asnIpInput').val(ip).trigger('input');
            $('#asnOverrideInput').focus();
          })
      );
    });
  }

  function refreshSeenFetchIpsList() {
    var dl = $('#seenFetchIpsList').empty();
    // Only suggest IPs that don't already have an override -- an already-labeled
    // IP would just overwrite its own entry, so it's noise in the autocomplete.
    Object.keys(seenFetchIPs).filter(function (ip) { return !lookupAsnOverride(ip); }).sort().forEach(function (ip) {
      dl.append($('<option>').val(ip));
    });
  }

  function renderAsnOverridesTable() {
    var tbody = $('#asnOverridesTableBody').empty();
    var keys = Object.keys(asnOverrides).sort();

    if (keys.length === 0) {
      tbody.append('<tr id="asnOverridesEmptyRow"><td colspan="3" class="text-center text-muted">No ASN overrides defined yet.</td></tr>');
      return;
    }

    keys.forEach(function (ip) {
      var row = $('<tr>')
        .append($('<td>').text(ip))
        .append($('<td>').text(asnOverrides[ip]))
        .append(
          $('<td>').append(
            $('<button>', { 'class': 'btn btn-danger btn-sm', 'data-ip': ip })
              .html('<i class="ti ti-trash"></i>')
              .on('click', function () { deleteAsnOverride(ip); })
          )
        );
      tbody.append(row);
    });
  }

  function deleteAsnOverride(ip) {
    $.ajax({
      type: 'DELETE',
      url: ASN_OVERRIDE_BASE + '/' + encodeURIComponent(ip),
      success: function () {
        fetchAsnOverrides(function () {
          renderAsnOverridesTable();
          renderUnlabeledFetchIps();
          refreshSeenFetchIpsList();
          _syncMfSsLabel();
          if (cdr_table) cdr_table.draw(false);
        });
      },
      error: function (xhr) {
        alert('Failed to delete override: ' + (xhr.responseJSON && xhr.responseJSON.error || xhr.statusText));
      }
    });
  }

  // -------------------------------------------------------------------------
  // Multi-filter widget
  // -------------------------------------------------------------------------

  function _cdrFilterReload() {
    clearTimeout(_cdrFilterTimer);
    _cdrFilterTimer = setTimeout(function () {
      if (cdr_table) {
        changeLoadingState(true);
        cdr_table.ajax.reload();
      }
    }, 400);
  }

  // OCN / Recipient Carrier / Media IP Label / Quality Flags / SIP Code /
  // STIR-SHAKEN IP / STIR-SHAKEN Label (the checkbox multi-filters above) and
  // the table's own Search box all defer to the "Apply Filters" button rather
  // than re-querying on every keystroke/toggle -- each of those can now be a
  // genuinely expensive query, so batching several changes into one request
  // matters. Everything else that calls _cdrFilterReload() directly (carrier
  // dropdown, date range, media label / ASN override add-delete) still applies
  // immediately -- those are single deliberate actions, not repeated toggles.
  function _markCdrFiltersPending() {
    $('#cdrFilterPendingBadge').show();
  }

  function _applyCdrFilters() {
    $('#cdrFilterPendingBadge').hide();
    if (!cdr_table) return;
    changeLoadingState(true);
    // A synchronous throw here (as opposed to an ajax failure, handled by
    // the `error` callback in loadCDRDataTable) means .draw() never actually
    // fired -- nothing is in flight, so it's safe to clear the spinner right
    // here instead of leaving it stuck forever waiting for a request that
    // was never sent.
    try {
      cdr_table.search($('#cdrs_wrapper .dt-search input[type="search"]').val()).draw();
    } catch (e) {
      changeLoadingState(false);
      showCdrAjaxError('applying filters', null, e.message, null);
    }
  }

  function _syncMfLabel() {
    var seenLbls = {}, uniqueLabels = [];
    Object.keys(mediaLabels).forEach(function (ip) {
      var lbl = mediaLabels[ip];
      if (!seenLbls[lbl]) { seenLbls[lbl] = true; uniqueLabels.push(lbl); }
    });
    if (mfLabel) mfLabel.load(uniqueLabels.sort());
  }

  /** Same as _syncMfLabel() but for STIR/SHAKEN ASN override labels. */
  function _syncMfSsLabel() {
    var seenLbls = {}, uniqueLabels = [];
    Object.keys(asnOverrides).forEach(function (ip) {
      var lbl = asnOverrides[ip];
      if (!seenLbls[lbl]) { seenLbls[lbl] = true; uniqueLabels.push(lbl); }
    });
    if (mfSsLabel) mfSsLabel.load(uniqueLabels.sort());
  }

  function MultiFilter(inputId, panelId, listId, badgeId, paramName, displayFn) {
    this._inputId   = inputId;
    this._panelId   = panelId;
    this._listId    = listId;
    this._badgeId   = badgeId;
    this._paramName = paramName;
    this._displayFn = displayFn || null;   // optional: value -> display text (e.g. "IP (label)")
    this._checked   = {};
    this._values    = [];
    this._init();
  }

  MultiFilter.prototype._init = function () {
    var self   = this;
    var $input = $('#' + self._inputId);
    var $panel = $('#' + self._panelId);

    $input.on('focus', function () {
      self._renderList($input.val());
      $panel.show();
    });

    $input.on('input', function () {
      self._renderList($(this).val());
      $panel.show();
      // Typed but not yet checked against a suggestion -- applyTo() falls
      // back to this raw text as a filter value, so it counts as a pending
      // change too (see MultiFilter.prototype.applyTo).
      _markCdrFiltersPending();
    });

    $input.on('keydown', function (e) {
      if (e.key === 'Enter' || e.keyCode === 13) {
        e.preventDefault();
        _applyCdrFilters();
      }
    });

    $(document).on('mousedown.mf_' + self._inputId, function (e) {
      var $wrap = $input.closest('.cdr-mf');
      if ($wrap.length && !$wrap[0].contains(e.target)) {
        $panel.hide();
      }
    });

    $panel.find('.cdr-mf-clear').on('click', function (e) {
      e.preventDefault();
      self.clear();
    });

    // Checking a box here only records the pending change (see the checkbox
    // 'change' handler in _renderList) -- it does not re-query on its own.
    // This link is the fix for that being non-obvious: without it, the only
    // way to actually run the filter is the single "Apply Filters" button at
    // the far end of the filter bar, with nothing in this panel pointing to
    // it, so a checked box that doesn't change the table looks like a broken
    // filter rather than a pending one.
    $panel.find('.cdr-mf-apply').on('click', function (e) {
      e.preventDefault();
      $panel.hide();
      _applyCdrFilters();
    });
  };

  MultiFilter.prototype._renderList = function (q) {
    var self  = this;
    q = (q || '').toLowerCase().trim();
    var $list = $('#' + self._listId);
    $list.empty();
    $list.closest('.cdr-mf-panel').find('.cdr-mf-empty').remove();

    // Search matches the display text (e.g. "1.2.3.4 (Bandwidth)") when a
    // displayFn is set, so typing a label name finds its IP too -- not just
    // the raw value.
    var matched = q
      ? self._values.filter(function (v) {
          var disp = self._displayFn ? self._displayFn(v) : v;
          return disp.toLowerCase().indexOf(q) !== -1;
        })
      : self._values;

    if (!matched.length) {
      $list.before('<div class="cdr-mf-empty">No results</div>');
      return;
    }

    matched.forEach(function (v) {
      var uid  = 'mf_' + self._inputId + '_' + v.replace(/[^a-z0-9]/gi, '_');
      var disp = self._displayFn ? self._displayFn(v) : v;
      var escVal  = $('<span>').text(v).html();
      var escDisp = $('<span>').text(disp).html();
      var chk = self._checked[v] ? ' checked' : '';
      $list.append(
        '<li><label><input type="checkbox" class="form-check-input mt-0" id="' + uid + '" value="' + escVal + '"' + chk + '> ' + escDisp + '</label></li>'
      );
    });

    $list.find('input[type="checkbox"]').on('change', function () {
      var val = $(this).val();
      if ($(this).is(':checked')) {
        self._checked[val] = true;
      } else {
        delete self._checked[val];
      }
      self._updateBadge();
      // Doesn't reload the table -- applyTo() reads this._checked fresh
      // whenever the next ajax request actually fires, so all this needs to
      // do is record the change and let the Apply Filters button (or another
      // trigger, e.g. changing carrier/date range) decide when that happens.
      _markCdrFiltersPending();
    });
  };

  MultiFilter.prototype._updateBadge = function () {
    var count  = Object.keys(this._checked).length;
    var $badge = $('#' + this._badgeId);
    if (count > 0) { $badge.text(count).show(); }
    else           { $badge.hide(); }
  };

  MultiFilter.prototype.load = function (values) {
    this._values = values || [];
    if ($('#' + this._panelId).is(':visible')) {
      this._renderList($('#' + this._inputId).val());
    }
  };

  MultiFilter.prototype.applyTo = function (d) {
    var checked = Object.keys(this._checked);
    if (checked.length) {
      d[this._paramName + '_in'] = checked.join('|');
    } else {
      var q = $('#' + this._inputId).val().trim();
      if (q) d[this._paramName] = q;
    }
  };

  MultiFilter.prototype.clear = function () {
    this._checked = {};
    $('#' + this._inputId).val('');
    this._renderList('');
    this._updateBadge();
    _markCdrFiltersPending();
  };

  function loadFilterValues(gwgroupid, search) {
    var url = window.location.origin + '/enhanced-cdrs/api/filter-values/' + gwgroupid;
    var params = {
      dtfilter:     $('#cdr-filter-dtstart').val(),
      dtfilter_end: $('#cdr-filter-dtend').val()
    };
    if (search) params.search = search;
    $.ajax({
      type: 'POST',  // same URL-length reason as the CDR table's ajax
      url: url,
      data: params,
      dataType: 'json',
      success: function (resp) {
        if (mfOcn)     mfOcn.load(resp.ocn         || []);
        if (mfRcpt)    mfRcpt.load(resp.lrn_company || []);
        if (mfSipCode) mfSipCode.load(resp.sip_codes || []);
        // Already-labeled IPs are better found via the STIR/SHAKEN Label filter --
        // hide them here to keep this list to genuinely unlabeled IPs.
        if (mfSsIp)    mfSsIp.load((resp.ss_fetch_ips || []).filter(function (ip) { return !lookupAsnOverride(ip); }));
      }
    });
  }

  // -------------------------------------------------------------------------
  // Document ready
  // -------------------------------------------------------------------------

  function loadProviderDropdown() {
    $.ajax({
      type: 'GET',
      url: window.location.origin + '/lcr/carriers',
      dataType: 'json',
      success: function (resp) {
        var $sel = $('#cdr-filter-carrier');
        var prev = $sel.val();
        $sel.find('option:not(:first-child)').remove();
        (resp.data || []).forEach(function (c) {
          $sel.append($('<option>').val(c.name).text(c.name));
        });
        if (prev) $sel.val(prev);
      }
    });
  }

  $(document).ready(function () {

    loadProviderDropdown();

    mfOcn     = new MultiFilter('cdr-mf-ocn-input',     'cdr-mf-ocn-panel',     'cdr-mf-ocn-list',     'cdr-mf-ocn-badge',     'filter_ocn');
    mfRcpt    = new MultiFilter('cdr-mf-rcpt-input',    'cdr-mf-rcpt-panel',    'cdr-mf-rcpt-list',    'cdr-mf-rcpt-badge',    'filter_lrn_company');
    mfLabel   = new MultiFilter('cdr-mf-label-input',   'cdr-mf-label-panel',   'cdr-mf-label-list',   'cdr-mf-label-badge',   'filter_media_label');
    mfQflags  = new MultiFilter('cdr-mf-qflags-input',  'cdr-mf-qflags-panel',  'cdr-mf-qflags-list',  'cdr-mf-qflags-badge',  'filter_quality_flag');
    mfSipCode = new MultiFilter('cdr-mf-sipcode-input', 'cdr-mf-sipcode-panel', 'cdr-mf-sipcode-list', 'cdr-mf-sipcode-badge', 'filter_sip_code');
    mfSsIp    = new MultiFilter('cdr-mf-ssip-input',    'cdr-mf-ssip-panel',    'cdr-mf-ssip-list',    'cdr-mf-ssip-badge',    'filter_ss_ip', function (ip) {
      var lbl = lookupAsnOverride(ip);
      return lbl ? ip + ' (' + lbl + ')' : ip;
    });
    mfSsLabel = new MultiFilter('cdr-mf-sslabel-input', 'cdr-mf-sslabel-panel', 'cdr-mf-sslabel-list', 'cdr-mf-sslabel-badge', 'filter_ss_label');
    mfQflags.load(QUALITY_FLAGS);

    // Date range: defaults to the last 2 days. Narrowing this is what actually
    // makes search/filter fast -- without it every request dedups + joins the
    // gateway group's entire call history.
    function _fmtDate(d) {
      return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
    }
    var todayDate = new Date();
    var twoDaysAgoDate = new Date();
    twoDaysAgoDate.setDate(todayDate.getDate() - 2);
    $('#cdr-filter-dtstart').val(_fmtDate(twoDaysAgoDate));
    $('#cdr-filter-dtend').val(_fmtDate(todayDate));

    // Native <input type="date"> (value is already yyyy-mm-dd, the same
    // format the API received from bootstrap-datepicker). max = today stands
    // in for the old endDate: '0d'; start/end bound each other's picker like
    // the old input-daterange did.
    function _syncDateBounds() {
      var today = _fmtDate(new Date());
      var start = $('#cdr-filter-dtstart').val();
      var end   = $('#cdr-filter-dtend').val();
      $('#cdr-filter-dtstart').attr('max', end || today);
      $('#cdr-filter-dtend').attr({ min: start || null, max: today });
    }
    _syncDateBounds();

    $('#cdr-filter-dtstart, #cdr-filter-dtend').on('change', function () {
      _syncDateBounds();
      _cdrFilterReload();
    });

    // ASN overrides don't gate the table load -- fetch independently
    fetchAsnOverrides(function () {
      _syncMfSsLabel();
    });

    // Fetch labels first, then load endpoint groups
    fetchLabels(function () {
      _syncMfLabel();

      $.ajax({
        type: 'GET',
        url: API_BASE_URL + "endpointgroups",
        dataType: 'json',
        contentType: 'application/json; charset=utf-8',
        success: function (response) {
          for (var i = 0; i < response.data.length; i++) {
            epgroup_select.append(
              "<option value='" + response.data[i].gwgroupid + "'>" + response.data[i].name + "</option>"
            );
          }
          // Auto-select group from URL param ?gwgroupid=X, else first group
          var urlParams = new URLSearchParams(window.location.search);
          var preselect = urlParams.get('gwgroupid');
          var target = preselect
            ? epgroup_select.find('option[value="' + parseInt(preselect, 10) + '"]')
            : null;
          var first = (target && target.length)
            ? target
            : epgroup_select.find('option:not(.d-none):not([disabled])').first();
          if (first.length) {
            first.prop('selected', true);
            loadCDRDataTable(first.val());
            loadFilterValues(first.val());
          }
        }
      });
    });

    // Default ON = Destination Group hidden, Source Address hidden
    // bootstrap5-toggle has no jQuery plugin: call it on the input element
    if (dst_grp_toggle[0]) dst_grp_toggle[0].bootstrapToggle('on');
    if (src_addr_toggle[0]) src_addr_toggle[0].bootstrapToggle('on');

    // Toggle Destination Group column visibility (ON = hidden)
    dst_grp_toggle.change(function () {
      var hide = $(this).is(':checked');
      if (cdr_table) {
        cdr_table.column(DST_GRP_COL).visible(!hide);
      }
    });

    // Toggle Source Address column visibility (ON = hidden)
    src_addr_toggle.change(function () {
      var hide = $(this).is(':checked');
      if (cdr_table) {
        cdr_table.column(SRC_ADDR_COL).visible(!hide);
      }
    });

    epgroup_select.change(function () {
      var gwid = epgroup_select.find('option:selected').val();
      loadCDRDataTable(gwid);
      loadFilterValues(gwid);
    });

    $('#cdr-filter-carrier').on('change', _cdrFilterReload);

    $('#downloadCDR').click(function () {
      var gwgroupid = epgroup_select.val();
      window.location.href = API_BASE_URL + 'cdrs/endpointgroups/' + gwgroupid +
        '?type=csv&filter=' + getFilteredCdrIds().join(',');
    });

    $('#refreshCDR').click(function () {
      loadCDRDataTable(epgroup_select.find('option:selected').val());
    });

    // ---- Labels modal ----

    $('#mediaLabelsModal').on('show.bs.modal', function () {
      renderLabelsTable();
      refreshSeenIpsList();
      renderUnlabeledIps();
    });

    // ASN suggestion: debounced lookup as the user types an IP/CIDR
    var _suggestTimer = null;
    $('#labelIpInput').on('input', function () {
      var ip = $(this).val().trim();
      clearTimeout(_suggestTimer);
      $('#labelSuggestion').hide().text('');
      $('#labelRdns').hide().text('');
      if (!ip) return;
      _suggestTimer = setTimeout(function () {
        $.ajax({
          type: 'GET',
          url: LABEL_BASE + '/suggest',
          data: { ip: ip },
          dataType: 'json',
          success: function (resp) {
            if (resp.suggestion) {
              $('#labelSuggestion').text('Suggested: ' + resp.suggestion).show();
            }
            if (resp.rdns) {
              $('#labelRdns').text('rDNS: ' + resp.rdns).show();
            } else {
              $('#labelRdns').hide().text('');
            }
          }
        });
      }, 600);
    });

    $('#labelSuggestion').on('click', function () {
      var text = $(this).text().replace(/^Suggested:\s*/, '').trim();
      if (text) {
        $('#labelNameInput').val(text);
        $(this).hide();
      }
    });

    $('#addLabelForm').on('submit', function (e) {
      e.preventDefault();
      var ip  = $('#labelIpInput').val().trim();
      var lbl = $('#labelNameInput').val().trim();
      if (!ip || !lbl) return;

      $.ajax({
        type: 'POST',
        url: LABEL_BASE,
        contentType: 'application/json',
        data: JSON.stringify({ ip_addr: ip, label: lbl }),
        success: function () {
          $('#labelIpInput').val('');
          $('#labelNameInput').val('');
          fetchLabels(function () {
            renderLabelsTable();
            renderUnlabeledIps();
            refreshSeenIpsList();
            _syncMfLabel();
            if (cdr_table) cdr_table.draw(false);
          });
        },
        error: function (xhr) {
          alert('Failed to save label: ' + (xhr.responseJSON && xhr.responseJSON.error || xhr.statusText));
        }
      });
    });

    // ---- ASN Overrides modal ----

    $('#asnOverridesModal').on('show.bs.modal', function () {
      renderAsnOverridesTable();
      refreshSeenFetchIpsList();
      renderUnlabeledFetchIps();
    });

    // ASN suggestion: debounced lookup as the user types an IP/CIDR
    var _asnSuggestTimer = null;
    $('#asnIpInput').on('input', function () {
      var ip = $(this).val().trim();
      clearTimeout(_asnSuggestTimer);
      $('#asnSuggestion').hide().text('');
      $('#asnRdns').hide().text('');
      if (!ip) return;
      _asnSuggestTimer = setTimeout(function () {
        $.ajax({
          type: 'GET',
          url: ASN_OVERRIDE_BASE + '/suggest',
          data: { ip: ip },
          dataType: 'json',
          success: function (resp) {
            if (resp.suggestion) {
              $('#asnSuggestion').text('Suggested: ' + resp.suggestion).show();
            }
            if (resp.rdns) {
              $('#asnRdns').text('rDNS: ' + resp.rdns).show();
            } else {
              $('#asnRdns').hide().text('');
            }
          }
        });
      }, 600);
    });

    $('#asnSuggestion').on('click', function () {
      var text = $(this).text().replace(/^Suggested:\s*/, '').trim();
      if (text) {
        $('#asnOverrideInput').val(text);
        $(this).hide();
      }
    });

    $('#addAsnOverrideForm').on('submit', function (e) {
      e.preventDefault();
      var ip = $('#asnIpInput').val().trim();
      var ov = $('#asnOverrideInput').val().trim();
      if (!ip || !ov) return;

      $.ajax({
        type: 'POST',
        url: ASN_OVERRIDE_BASE,
        contentType: 'application/json',
        data: JSON.stringify({ ip_addr: ip, override: ov }),
        success: function () {
          $('#asnIpInput').val('');
          $('#asnOverrideInput').val('');
          fetchAsnOverrides(function () {
            renderAsnOverridesTable();
            renderUnlabeledFetchIps();
            refreshSeenFetchIpsList();
            _syncMfSsLabel();
            if (cdr_table) cdr_table.draw(false);
          });
        },
        error: function (xhr) {
          alert('Failed to save override: ' + (xhr.responseJSON && xhr.responseJSON.error || xhr.statusText));
        }
      });
    });

  });


  // -------------------------------------------------------------------------
  // Read-only bridge for fas_email.js (the FAS trouble-report composer), so it
  // can reuse this page's row data, label lookups and caches without
  // duplicating them.
  // -------------------------------------------------------------------------

  window.EnhancedCdrs = {
    /** Row objects on the currently displayed DataTables page. */
    currentRows: function () {
      return cdr_table ? cdr_table.rows({ page: 'current' }).data().toArray() : [];
    },
    /** URL + params of the grid's last CDR request, to re-query every filtered row. */
    lastRequest: function () {
      return cdr_table ? { url: cdr_table.ajax.url(), params: cdr_table.ajax.params() } : null;
    },
    lookupLabel: lookupLabel,
    lookupLabelKey: lookupLabelKey,
    buildExcludeSet: buildExcludeSet,
    ipList: ipList,
    hasIpMismatch: hasIpMismatch,
    npanxxFromLrn: npanxxFromLrn,
    /** TelcoData cache for rows whose lrn_company arrived after the page draw. */
    lrnCarrier: function (npanxx) { return lrnCarriers[npanxx] || null; },
    ipIntelBase: IP_INTEL_BASE
  };

})(window, document);
