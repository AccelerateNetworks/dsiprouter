;(function (window, document) {
  'use strict';

  /* ── state ──────────────────────────────────────────────────────────────── */
  var carriers  = [];   // [{id, name, gwgroupid, priority, enabled, gwgroup_name}]
  var overrides = [];   // [{id, override_type, override_value, carrier_id, ...}]
  var carrierDT, ratedeckDT, overrideDT;

  /* ── helpers ────────────────────────────────────────────────────────────── */
  function jsonFetch(url, opts) {
    opts = opts || {};
    var defaults = { headers: { 'Content-Type': 'application/json' } };
    return fetch(url, Object.assign({}, defaults, opts))
      .then(function (r) { return r.json(); });
  }

  function showAlert(msg, type) {
    type = type || 'success';
    var html = '<div class="alert alert-' + type + ' alert-dismissible" role="alert">'
      + msg
      + '<button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>'
      + '</div>';
    $('.content-section').prepend(html);
    setTimeout(function () { $('.alert').first().fadeOut(500, function () { $(this).remove(); }); }, 5000);
  }

  function enabledBadge(val) {
    return val ? '<span class="badge text-bg-success">Yes</span>'
               : '<span class="badge text-bg-secondary">No</span>';
  }

  function ovrTypeBadge(t) {
    var cls = { lrn: 'text-bg-info badge-lrn', ocn: 'text-bg-warning badge-ocn', number: 'text-bg-danger badge-number' }[t] || 'text-bg-secondary';
    return '<span class="badge ' + cls + '">' + t.toUpperCase() + '</span>';
  }

  function getToggleVal(id) { return $('#' + id).prop('checked'); }
  /* bootstrap5-toggle (ecmas build) has no jQuery plugin; it watches the input's
     `checked` property, so setting it also updates an already-built toggle */
  function setToggleVal(id, val) {
    var el = document.getElementById(id);
    if (el) { el.checked = !!val; }
  }

  /* bootstrap5-toggle throws if constructed while hidden, so build (or re-render,
     to fix sizing) the .lcr-toggle switches once their modal / tab is visible */
  function initToggles(container) {
    $(container).find('input.lcr-toggle').each(function () {
      if (!this.bsToggle && this.offsetParent !== null) {
        this.bootstrapToggle();
      }
    });
  }

  function esc(s) {
    if (s == null) return '';
    return String(s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  /* ── carrier dropdown builder ───────────────────────────────────────────── */
  function buildCarrierOptions(sel, selectedId) {
    var $s = $(sel).empty();
    carriers.forEach(function (c) {
      $s.append($('<option>').val(c.id).text(c.name + ' (' + c.gwgroup_name + ')'));
    });
    if (selectedId != null) { $s.val(selectedId); }
  }

  function rebuildAllCarrierDropdowns(selectedId) {
    // filter dropdown in rate deck tab
    var prev = $('#rd-carrier-filter').val();
    $('#rd-carrier-filter').find('option:not(:first-child)').remove();
    carriers.forEach(function (c) {
      $('#rd-carrier-filter').append($('<option>').val(c.id).text(c.name));
    });
    $('#rd-carrier-filter').val(prev || '');

    // all modal selects
    $('.rd-carrier-select, .ovr-carrier-select').each(function () {
      buildCarrierOptions(this, selectedId);
    });
  }

  /* ════════════════════════════════════════════════════════════════════════
     CARRIERS
  ════════════════════════════════════════════════════════════════════════ */
  function loadCarriers(cb) {
    return jsonFetch('/lcr/carriers').then(function (resp) {
      if (!resp.success) { showAlert('Failed to load carriers: ' + resp.error, 'danger'); return; }
      carriers = resp.data;
      renderCarriers();
      rebuildAllCarrierDropdowns();
      if (cb) cb();
    });
  }

  function renderCarriers() {
    /* destroy before refilling: destroy() puts the rows DataTables held back
       into the tbody, which duplicated stale rows after a reload */
    if (carrierDT) { try { carrierDT.destroy(); } catch(e){} carrierDT = null; }
    var tbody = $('#tbl-carriers tbody').empty();
    carriers.forEach(function (c) {
      tbody.append(
        '<tr data-id="' + c.id + '">'
        + '<td>' + c.id + '</td>'
        + '<td>' + esc(c.name) + '</td>'
        + '<td>' + esc(c.gwgroup_name) + ' <small class="text-muted">(gwgroup ' + c.gwgroupid + ')</small></td>'
        + '<td>' + c.priority + '</td>'
        + '<td>' + enabledBadge(c.enabled) + '</td>'
        + '<td>'
        + '  <button class="btn btn-primary btn-sm btn-carrier-edit" data-id="' + c.id + '">'
        + '    <i class="ti ti-pencil"></i></button> '
        + '  <button class="btn btn-danger btn-sm btn-carrier-delete" data-id="' + c.id + '">'
        + '    <i class="ti ti-trash"></i></button>'
        + '</td></tr>'
      );
    });
    try {
      carrierDT = $('#tbl-carriers').DataTable({
        order: [[0, 'asc']],
        columnDefs: [{ orderable: false, targets: [5] }]
      });
    } catch(e) { /* table may be hidden (non-active tab) — skip DT init */ }
  }

  /* add — refresh carriers list first, then open modal */
  $('#btn-add-carrier').on('click', function () {
    loadCarriers(function () {
      $('#ca-name').val('');
      $('#ca-priority').val(0);
      setToggleVal('ca-enabled', true);
      $('#modal-carrier-add').modal('show');
    });
  });

  $('#btn-carrier-add-save').on('click', function () {
    var payload = {
      name:      $('#ca-name').val().trim(),
      gwgroupid: $('#ca-gwgroupid').val(),
      priority:  parseInt($('#ca-priority').val()) || 0,
      enabled:   getToggleVal('ca-enabled')
    };
    if (!payload.name) { showAlert('Name is required', 'warning'); return; }
    jsonFetch('/lcr/carriers', { method: 'POST', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-carrier-add').modal('hide');
        loadCarriers();
        showAlert('Carrier added.');
      });
  });

  /* edit — refresh carriers list first, then open modal */
  $(document).on('click', '.btn-carrier-edit', function () {
    var id = parseInt($(this).data('id'));
    loadCarriers(function () {
      var c = carriers.find(function (x) { return x.id === id; });
      if (!c) return;
      $('#ce-id').val(c.id);
      $('#ce-name').val(c.name);
      $('#ce-gwgroupid').val(c.gwgroupid);
      $('#ce-priority').val(c.priority);
      setToggleVal('ce-enabled', !!c.enabled);
      $('#modal-carrier-edit').modal('show');
    });
  });

  $('#btn-carrier-edit-save').on('click', function () {
    var id = $('#ce-id').val();
    var payload = {
      name:      $('#ce-name').val().trim(),
      gwgroupid: $('#ce-gwgroupid').val(),
      priority:  parseInt($('#ce-priority').val()) || 0,
      enabled:   getToggleVal('ce-enabled')
    };
    jsonFetch('/lcr/carriers/' + id, { method: 'PUT', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-carrier-edit').modal('hide');
        loadCarriers();
        showAlert('Carrier updated.');
      });
  });

  /* delete */
  $(document).on('click', '.btn-carrier-delete', function () {
    var id = parseInt($(this).data('id'));
    var c = carriers.find(function (x) { return x.id === id; });
    if (!c) return;
    $('#cd-id').val(c.id);
    $('#cd-name').text(c.name);
    $('#modal-carrier-delete').modal('show');
  });

  $('#btn-carrier-delete-confirm').on('click', function () {
    var id = $('#cd-id').val();
    jsonFetch('/lcr/carriers/' + id, { method: 'DELETE' })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-carrier-delete').modal('hide');
        loadCarriers(function () { loadRatedeck(); loadOverrides(); });
        showAlert('Carrier and related data deleted.');
      });
  });


  /* ════════════════════════════════════════════════════════════════════════
     RATE DECK  (server-side DataTables – no client-side array)
  ════════════════════════════════════════════════════════════════════════ */

  function initRatedeckDT() {
    if (ratedeckDT) { try { ratedeckDT.destroy(); } catch(e){} }
    ratedeckDT = $('#tbl-ratedeck').DataTable({
      serverSide:  true,
      processing:  true,
      ajax: {
        url:  '/lcr/ratedeck/dt',
        type: 'GET',
        data: function (d) {
          d.carrier_id = $('#rd-carrier-filter').val() || '';
        }
      },
      columns: [
        { data: 'id' },
        { data: 'carrier_name' },
        { data: 'dest_code' },
        { data: 'inter_rate' },
        { data: 'intra_rate' },
        { data: 'enabled' },
        { data: null, defaultContent: '', orderable: false }
      ],
      columnDefs: [
        {
          targets: 2,
          render: function (d) { return '<code>' + esc(d) + '</code>'; }
        },
        {
          targets: [3, 4],
          className: 'rate-small',
          render: function (d) { return '$' + parseFloat(d).toFixed(6); }
        },
        {
          targets: 5,
          render: function (d) { return enabledBadge(d); }
        },
        {
          targets: 6,
          render: function (d, type, row) {
            return '<button class="btn btn-primary btn-sm btn-rd-edit" data-id="' + row.id + '">'
              + '<i class="ti ti-pencil"></i></button> '
              + '<button class="btn btn-danger btn-sm btn-rd-delete" data-id="' + row.id + '">'
              + '<i class="ti ti-trash"></i></button>';
          }
        }
      ],
      order:      [[1, 'asc'], [2, 'asc']],
      pageLength: 25,
      lengthMenu: [10, 25, 50, 100, 250],
      language: {
        processing: '<span class="spinner-border spinner-border-sm"></span> Loading…',
        emptyTable: 'No rate deck entries. Import a file or add entries manually.'
      }
    });
  }

  /* loadRatedeck: just ask the server-side DT to refetch */
  function loadRatedeck() {
    if (ratedeckDT) {
      ratedeckDT.ajax.reload(null, false);   // false = keep current page
    }
  }

  /* carrier filter reloads from page 1 */
  $('#rd-carrier-filter').on('change', function () {
    if (ratedeckDT) { ratedeckDT.ajax.reload(null, true); }
  });

  /* export CSV — uses current carrier filter */
  $('#btn-export-ratedeck').on('click', function () {
    var cid = $('#rd-carrier-filter').val();
    window.location.href = '/lcr/ratedeck/export' + (cid ? '?carrier_id=' + cid : '');
  });

  /* add — refresh carriers first, then open modal */
  $('#btn-add-ratedeck').on('click', function () {
    loadCarriers(function () {
      buildCarrierOptions('#ra-carrier');
      $('#ra-destcode').val('');
      $('#ra-inter,#ra-intra').val('0.000000');
      setToggleVal('ra-enabled', true);
      $('#modal-rd-add').modal('show');
    });
  });

  $('#btn-rd-add-save').on('click', function () {
    var payload = {
      carrier_id: $('#ra-carrier').val(),
      dest_code:  $('#ra-destcode').val().trim(),
      inter_rate: parseFloat($('#ra-inter').val()) || 0,
      intra_rate: parseFloat($('#ra-intra').val()) || 0,
      enabled:    getToggleVal('ra-enabled')
    };
    jsonFetch('/lcr/ratedeck', { method: 'POST', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-rd-add').modal('hide');
        loadRatedeck();
        showAlert('Entry added.');
      });
  });

  /* edit — get row data straight from the DT, refresh carriers, open modal */
  $(document).on('click', '.btn-rd-edit', function () {
    var row = ratedeckDT ? ratedeckDT.row($(this).closest('tr')).data() : null;
    if (!row) return;
    loadCarriers(function () {
      buildCarrierOptions('#re-carrier', row.carrier_id);
      $('#re-id').val(row.id);
      $('#re-destcode').val(row.dest_code);
      $('#re-inter').val(parseFloat(row.inter_rate).toFixed(6));
      $('#re-intra').val(parseFloat(row.intra_rate).toFixed(6));
      setToggleVal('re-enabled', !!row.enabled);
      $('#modal-rd-edit').modal('show');
    });
  });

  $('#btn-rd-edit-save').on('click', function () {
    var id = $('#re-id').val();
    var payload = {
      carrier_id: $('#re-carrier').val(),
      dest_code:  $('#re-destcode').val().trim(),
      inter_rate: parseFloat($('#re-inter').val()) || 0,
      intra_rate: parseFloat($('#re-intra').val()) || 0,
      enabled:    getToggleVal('re-enabled')
    };
    jsonFetch('/lcr/ratedeck/' + id, { method: 'PUT', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-rd-edit').modal('hide');
        loadRatedeck();
        showAlert('Entry updated.');
      });
  });

  /* delete — get row data from DT */
  $(document).on('click', '.btn-rd-delete', function () {
    var row = ratedeckDT ? ratedeckDT.row($(this).closest('tr')).data() : null;
    if (!row) return;
    $('#rd-del-id').val(row.id);
    $('#rd-del-dc').text(row.dest_code + ' (' + row.carrier_name + ')');
    $('#modal-rd-delete').modal('show');
  });

  $('#btn-rd-delete-confirm').on('click', function () {
    var id = $('#rd-del-id').val();
    jsonFetch('/lcr/ratedeck/' + id, { method: 'DELETE' })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-rd-delete').modal('hide');
        loadRatedeck();
        showAlert('Entry deleted.');
      });
  });

  /* import — refresh carriers first, then open modal */
  $('#btn-import-ratedeck').on('click', function () {
    loadCarriers(function () {
      buildCarrierOptions('#ri-carrier');
      $('#ri-replace').prop('checked', false);
      $('#ri-file').val('');
      _importFile = null;
      $drop.find('i').attr('class', 'ti ti-upload fs-1');
      $drop.find('.import-filename').remove();
      $('#btn-ri-upload').prop('disabled', true).text('Upload');
      $('#ri-results').hide().text('');
      $('#modal-rd-import').modal('show');
    });
  });

  /* drag and drop */
  var $drop = $('#ri-drop');
  $drop.on('click', function () { $('#ri-file').click(); });
  $drop.on('dragover', function (e) { e.preventDefault(); $drop.addClass('dragover'); });
  $drop.on('dragleave', function () { $drop.removeClass('dragover'); });
  $drop.on('drop', function (e) {
    e.preventDefault();
    $drop.removeClass('dragover');
    var files = e.originalEvent.dataTransfer.files;
    if (files.length) { selectImportFile(files[0]); }
  });
  $('#ri-file').on('change', function () {
    if (this.files.length) { selectImportFile(this.files[0]); }
  });

  var _importFile = null;
  function selectImportFile(f) {
    _importFile = f;
    $drop.find('i').attr('class', 'ti ti-file-text fs-1');
    $drop.find('.import-filename').remove();
    $drop.append('<div class="import-filename"><strong>' + esc(f.name) + '</strong></div>');
    $('#btn-ri-upload').prop('disabled', false);
  }

  $('#btn-ri-upload').on('click', function () {
    if (!_importFile) return;
    var cid     = $('#ri-carrier').val();
    var replace = $('#ri-replace').prop('checked') ? '1' : '0';
    var fd      = new FormData();
    fd.append('file', _importFile);
    fd.append('carrier_id', cid);
    fd.append('replace', replace);

    var $btn = $('#btn-ri-upload').prop('disabled', true).text('Uploading…');
    var $res = $('#ri-results').show().removeClass('alert-info alert-success alert-danger')
                               .addClass('alert-info').html('Uploading file…');

    fetch('/lcr/ratedeck/import?carrier_id=' + cid + '&replace=' + replace, {
      method: 'POST', body: fd
    }).then(function (r) { return r.json(); }).then(function (resp) {
      if (!resp.success) {
        $btn.prop('disabled', false).text('Upload');
        $res.removeClass('alert-info').addClass('alert-danger')
            .html('<strong>Error:</strong> ' + esc(resp.error));
        return;
      }
      // poll job status
      _pollImportJob(resp.job_id, $btn, $res);
    }).catch(function (e) {
      $btn.prop('disabled', false).text('Upload');
      $res.removeClass('alert-info').addClass('alert-danger').html('Upload failed: ' + esc(String(e)));
    });
  });

  function _pollImportJob(jobId, $btn, $res) {
    fetch('/lcr/ratedeck/import/' + jobId)
      .then(function (r) { return r.json(); })
      .then(function (job) {
        if (job.status === 'running') {
          $res.html('<span class="spinner-border spinner-border-sm"></span> ' + esc(job.message || 'Processing…'));
          setTimeout(function () { _pollImportJob(jobId, $btn, $res); }, 1500);
          return;
        }
        $btn.prop('disabled', false).text('Upload');
        $res.removeClass('alert-info');
        if (job.status === 'error') {
          $res.addClass('alert-danger').html('<strong>Error:</strong> ' + esc(job.message));
        } else {
          $res.addClass('alert-success');
          var msg = '<strong>Imported ' + job.inserted + ' entries.</strong>';
          if (job.errors && job.errors.length) {
            msg += ' Skipped ' + job.errors.length + ' row(s):<br><small>'
              + job.errors.slice(0, 10).map(esc).join('<br>') + '</small>';
          }
          $res.html(msg);
          loadRatedeck();
        }
      }).catch(function () {
        setTimeout(function () { _pollImportJob(jobId, $btn, $res); }, 2000);
      });
  }


  /* ════════════════════════════════════════════════════════════════════════
     OVERRIDES
  ════════════════════════════════════════════════════════════════════════ */
  var TYPE_HINTS = {
    lrn:    '10-digit LRN (Local Routing Number)',
    ocn:    '4-character OCN (Operating Company Number)',
    number: 'Full phone number (E.164 or 10-digit)'
  };

  function loadOverrides() {
    return jsonFetch('/lcr/overrides').then(function (resp) {
      if (!resp.success) { showAlert('Failed to load overrides: ' + resp.error, 'danger'); return; }
      overrides = resp.data;
      renderOverrides();
    });
  }

  function renderOverrides() {
    /* destroy before refilling (see renderCarriers) */
    if (overrideDT) { try { overrideDT.destroy(); } catch(e){} overrideDT = null; }
    var tbody = $('#tbl-overrides tbody').empty();
    overrides.forEach(function (o) {
      tbody.append(
        '<tr data-id="' + o.id + '">'
        + '<td>' + o.id + '</td>'
        + '<td>' + ovrTypeBadge(o.override_type) + '</td>'
        + '<td><code>' + esc(o.override_value) + '</code></td>'
        + '<td>' + esc(o.carrier_name) + '</td>'
        + '<td>' + o.priority + '</td>'
        + '<td>' + esc(o.description) + '</td>'
        + '<td>' + enabledBadge(o.enabled) + '</td>'
        + '<td>' + (o.stop_on_failure
            ? '<span class="badge text-bg-warning">Stop</span>'
              + (o.reply_code ? ' <span class="badge text-bg-secondary">' + o.reply_code + '</span>' : '')
            : '<span class="text-muted">—</span>') + '</td>'
        + '<td>'
        + '  <button class="btn btn-primary btn-sm btn-ovr-edit" data-id="' + o.id + '">'
        + '    <i class="ti ti-pencil"></i></button> '
        + '  <button class="btn btn-danger btn-sm btn-ovr-delete" data-id="' + o.id + '">'
        + '    <i class="ti ti-trash"></i></button>'
        + '</td></tr>'
      );
    });
    overrideDT = $('#tbl-overrides').DataTable({
      order: [[1, 'asc'], [4, 'desc']],
      columnDefs: [{ orderable: false, targets: [7] }]
    });
  }

  $('#oa-type').on('change', function () {
    $('#oa-type-hint').text(TYPE_HINTS[this.value] || '');
  });

  /* add — refresh carriers first */
  $('#btn-add-override').on('click', function () {
    loadCarriers(function () {
      buildCarrierOptions('#oa-carrier');
      $('#oa-type').val('lrn').trigger('change');
      $('#oa-value,#oa-desc').val('');
      $('#oa-priority').val(0);
      setToggleVal('oa-enabled', true);
      setToggleVal('oa-stop', false);
      $('#oa-reply').val('');
      $('#oa-reply-group').hide();
      $('#modal-ovr-add').modal('show');
    });
  });

  $('#btn-ovr-add-save').on('click', function () {
    var payload = {
      override_type:    $('#oa-type').val(),
      override_value:   $('#oa-value').val().trim(),
      carrier_id:       $('#oa-carrier').val(),
      priority:         parseInt($('#oa-priority').val()) || 0,
      description:      $('#oa-desc').val().trim(),
      enabled:          getToggleVal('oa-enabled'),
      stop_on_failure:  getToggleVal('oa-stop'),
      reply_code:       $('#oa-reply').val() || null
    };
    if (!payload.override_value) { showAlert('Value is required', 'warning'); return; }
    jsonFetch('/lcr/overrides', { method: 'POST', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-ovr-add').modal('hide');
        loadOverrides();
        showAlert('Override added.');
      });
  });

  /* edit — refresh carriers first */
  $(document).on('click', '.btn-ovr-edit', function () {
    var id = parseInt($(this).data('id'));
    loadCarriers(function () {
      var o = overrides.find(function (x) { return x.id === id; });
      if (!o) { loadOverrides(); return; }
      buildCarrierOptions('#oe-carrier', o.carrier_id);
      $('#oe-id').val(o.id);
      $('#oe-type').val(o.override_type);
      $('#oe-value').val(o.override_value);
      $('#oe-priority').val(o.priority);
      $('#oe-desc').val(o.description);
      setToggleVal('oe-enabled', !!o.enabled);
      setToggleVal('oe-stop', !!o.stop_on_failure);
      $('#oe-reply').val(o.reply_code || '');
      $('#oe-reply-group').toggle(!!o.stop_on_failure);
      $('#modal-ovr-edit').modal('show');
    });
  });

  $('#btn-ovr-edit-save').on('click', function () {
    var id = $('#oe-id').val();
    var payload = {
      override_type:    $('#oe-type').val(),
      override_value:   $('#oe-value').val().trim(),
      carrier_id:       $('#oe-carrier').val(),
      priority:         parseInt($('#oe-priority').val()) || 0,
      description:      $('#oe-desc').val().trim(),
      enabled:          getToggleVal('oe-enabled'),
      stop_on_failure:  getToggleVal('oe-stop'),
      reply_code:       $('#oe-reply').val() || null
    };
    jsonFetch('/lcr/overrides/' + id, { method: 'PUT', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-ovr-edit').modal('hide');
        loadOverrides();
        showAlert('Override updated.');
      });
  });

  /* delete */
  $(document).on('click', '.btn-ovr-delete', function () {
    var id = parseInt($(this).data('id'));
    var o = overrides.find(function (x) { return x.id === id; });
    if (!o) return;
    $('#od-id').val(o.id);
    $('#od-value').text(o.override_type.toUpperCase() + ': ' + o.override_value);
    $('#modal-ovr-delete').modal('show');
  });

  $('#btn-ovr-delete-confirm').on('click', function () {
    var id = $('#od-id').val();
    jsonFetch('/lcr/overrides/' + id, { method: 'DELETE' })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-ovr-delete').modal('hide');
        loadOverrides();
        showAlert('Override deleted.');
      });
  });


  /* ════════════════════════════════════════════════════════════════════════
     CARRIER EXCLUSIONS
  ════════════════════════════════════════════════════════════════════════ */
  var exclusions = [];

  function buildExclCarrierOptions(selector, selectedId) {
    var $sel = $(selector).empty();
    carriers.forEach(function (c) {
      var opt = $('<option>').val(c.id).text(c.name + ' (gw ' + c.gwgroupid + ')');
      if (selectedId && c.id === parseInt(selectedId)) opt.prop('selected', true);
      $sel.append(opt);
    });
  }

  function loadExclusions() {
    return jsonFetch('/lcr/exclusions').then(function (resp) {
      if (!resp.success) { showAlert('Error loading exclusions: ' + resp.error, 'danger'); return; }
      exclusions = resp.data;
      renderExclusions();
    });
  }

  function renderExclusions() {
    var tbody = '';
    exclusions.forEach(function (e) {
      tbody += '<tr>'
        + '<td>' + e.id + '</td>'
        + '<td>' + e.carrier_name + '</td>'
        + '<td><code>' + e.ocn + '</code></td>'
        + '<td>' + (e.description || '<span class="text-muted">—</span>') + '</td>'
        + '<td>' + (e.enabled
            ? '<span class="badge text-bg-success">Yes</span>'
            : '<span class="badge text-bg-secondary">No</span>') + '</td>'
        + '<td class="text-end">'
          + '<button class="btn btn-sm btn-outline-secondary btn-excl-edit" data-id="' + e.id + '"><i class="ti ti-pencil"></i></button> '
          + '<button class="btn btn-sm btn-danger btn-excl-delete" data-id="' + e.id + '"><i class="ti ti-trash"></i></button>'
        + '</td>'
        + '</tr>';
    });
    $('#tbl-exclusions tbody').html(tbody || '<tr><td colspan="6" class="text-center text-muted">No exclusions configured.</td></tr>');
  }

  /* add */
  $('#btn-add-exclusion').on('click', function () {
    loadCarriers(function () {
      buildExclCarrierOptions('#xa-carrier');
      $('#xa-ocn,#xa-desc').val('');
      setToggleVal('xa-enabled', true);
      $('#modal-excl-add').modal('show');
    });
  });

  $('#btn-excl-add-save').on('click', function () {
    var ocn = $('#xa-ocn').val().trim();
    if (!ocn) { showAlert('OCN is required', 'warning'); return; }
    var payload = {
      carrier_id:  $('#xa-carrier').val(),
      ocn:         ocn,
      description: $('#xa-desc').val().trim(),
      enabled:     getToggleVal('xa-enabled')
    };
    jsonFetch('/lcr/exclusions', { method: 'POST', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-excl-add').modal('hide');
        loadExclusions();
        showAlert('Exclusion added.');
      });
  });

  /* edit */
  $(document).on('click', '.btn-excl-edit', function () {
    var id = parseInt($(this).data('id'));
    loadCarriers(function () {
      var e = exclusions.find(function (x) { return x.id === id; });
      if (!e) { loadExclusions(); return; }
      buildExclCarrierOptions('#xe-carrier', e.carrier_id);
      $('#xe-id').val(e.id);
      $('#xe-ocn').val(e.ocn);
      $('#xe-desc').val(e.description);
      setToggleVal('xe-enabled', !!e.enabled);
      $('#modal-excl-edit').modal('show');
    });
  });

  $('#btn-excl-edit-save').on('click', function () {
    var id = $('#xe-id').val();
    var ocn = $('#xe-ocn').val().trim();
    if (!ocn) { showAlert('OCN is required', 'warning'); return; }
    var payload = {
      carrier_id:  $('#xe-carrier').val(),
      ocn:         ocn,
      description: $('#xe-desc').val().trim(),
      enabled:     getToggleVal('xe-enabled')
    };
    jsonFetch('/lcr/exclusions/' + id, { method: 'PUT', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-excl-edit').modal('hide');
        loadExclusions();
        showAlert('Exclusion updated.');
      });
  });

  /* delete */
  $(document).on('click', '.btn-excl-delete', function () {
    var id = parseInt($(this).data('id'));
    var e = exclusions.find(function (x) { return x.id === id; });
    if (!e) return;
    $('#xd-id').val(e.id);
    $('#xd-ocn').text(e.ocn);
    $('#xd-carrier').text(e.carrier_name);
    $('#modal-excl-delete').modal('show');
  });

  $('#btn-excl-delete-confirm').on('click', function () {
    var id = $('#xd-id').val();
    jsonFetch('/lcr/exclusions/' + id, { method: 'DELETE' })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-excl-delete').modal('hide');
        loadExclusions();
        showAlert('Exclusion deleted.');
      });
  });

  /* ════════════════════════════════════════════════════════════════════════
     STIR/SHAKEN ROUTES
  ════════════════════════════════════════════════════════════════════════ */
  var ssRoutes = [];
  var ssFetcherNames = {};   // fetch IP -> ASN override label or ip-api org

  var SSR_STATUS_CLASS = {
    degraded: 'danger', whitelisted: 'success', inconsistent: 'warning',
    never: 'secondary', learning: 'info', na: 'secondary'
  };

  function ssrStatusBadge(status, since, extraTitle) {
    return '<span class="badge text-bg-' + (SSR_STATUS_CLASS[status] || 'secondary') + '"'
      + ' title="' + esc((since ? 'since ' + since : '') + (extraTitle ? ' ' + extraTitle : '')) + '">'
      + esc(status === 'na' ? 'n/a' : status) + '</span>';
  }

  function ssrPct(hits, n) {
    if (!n) return '<span class="text-muted">—</span>';
    return (100 * hits / n).toFixed(1) + '% <span class="text-muted">(' + hits + '/' + n + ')</span>';
  }

  function loadSsRoutes() {
    return jsonFetch('/lcr/stirshaken-routes').then(function (resp) {
      if (!resp.success) { showAlert('Error loading STIR/SHAKEN routes: ' + resp.error, 'danger'); return; }
      ssRoutes = resp.data;
      ssFetcherNames = resp.fetcher_names || {};
      renderSsRoutes();
    });
  }

  function renderSsRoutes() {
    var filter = $('#ssr-status-filter').val();
    var counts = {}, dcounts = {}, dwatch = 0;
    ssRoutes.forEach(function (r) {
      counts[r.status] = (counts[r.status] || 0) + 1;
      dcounts[r.dest_status] = (dcounts[r.dest_status] || 0) + 1;
      if (r.dest_watch) dwatch++;
    });
    $('#ssr-summary').text('Lookups: ' + ['degraded', 'whitelisted', 'inconsistent', 'never', 'learning']
      .map(function (s) { return (counts[s] || 0) + ' ' + s; }).join(' · ')
      + '  |  Destination: ' + (dcounts.degraded || 0) + ' degraded · ' + dwatch + ' verify ≥97% · '
      + (dcounts.inconsistent || 0) + ' inconsistent · ' + (dcounts.never || 0) + ' never');

    var tbody = '';
    ssRoutes.forEach(function (r) {
      if (filter === 'dest-degraded' && r.dest_status !== 'degraded') return;
      if (filter === 'dest-watch' && !r.dest_watch) return;
      if (filter === 'dest-any' && (r.dest_status === 'na' || r.dest_status === 'learning')) return;
      if (filter === 'active' && r.status !== 'whitelisted' && r.status !== 'degraded' && r.override !== 'whitelist') return;
      if (filter === 'nolearning' && r.status === 'learning' && !r.override) return;
      if (filter && filter.indexOf('dest-') !== 0 && filter !== 'active' && filter !== 'nolearning' && r.status !== filter) return;

      var fetchers = (r.top_fetchers || '').split(',').filter(Boolean).map(function (f) {
        var i = f.lastIndexOf(':');
        var ip = f.slice(0, i), name = ssFetcherNames[ip];
        return (name ? esc(name) + ' ' : '') + '<code>' + esc(ip) + '</code>'
          + ' <span class="text-muted">×' + esc(f.slice(i + 1)) + '</span>';
      }).join('<br>');

      var destStatus = r.dest_status === 'na'
        ? '<span class="text-muted" title="destination company maps to no known carrier family">n/a</span>'
        : ssrStatusBadge(r.dest_status, r.dest_status_since, r.dest_family)
          + (r.dest_watch ? ' <span class="badge text-bg-primary" title="calls not verified by the destination get flagged">watched</span>' : '');

      var flagged = [];
      if (r.last_anomaly_at) flagged.push('no lookup: ' + esc(r.last_anomaly_at));
      if (r.last_dest_missing_at) flagged.push('dest: ' + esc(r.last_dest_missing_at));

      var ovr = '<select class="form-select form-select-sm ssr-override" style="width:auto;"'
        + ' data-carrier="' + r.carrier_id + '" data-ocn="' + esc(r.ocn) + '">'
        + '<option value=""' + (!r.override ? ' selected' : '') + '>Auto</option>'
        + '<option value="whitelist"' + (r.override === 'whitelist' ? ' selected' : '') + '>Always whitelist</option>'
        + '<option value="ignore"' + (r.override === 'ignore' ? ' selected' : '') + '>Never flag</option>'
        + '</select>';

      tbody += '<tr>'
        + '<td>' + esc(r.carrier_name) + '</td>'
        + '<td><code>' + esc(r.ocn) + '</code></td>'
        + '<td>' + (esc(r.company) || '<span class="text-muted">—</span>') + '</td>'
        + '<td>' + ssrStatusBadge(r.status, r.status_since) + '</td>'
        + '<td class="text-end">' + ssrPct(r.hits, r.branches) + '</td>'
        + '<td class="text-end">' + ssrPct(r.recent_hits, r.recent_branches) + '</td>'
        + '<td>' + destStatus + '</td>'
        + '<td class="text-end">' + ssrPct(r.dest_hits, r.dest_branches) + '</td>'
        + '<td class="text-end">' + ssrPct(r.dest_recent_hits, r.dest_recent_branches) + '</td>'
        + '<td style="font-size:11px;">' + (flagged.join('<br>') || '<span class="text-muted">—</span>') + '</td>'
        + '<td style="font-size:11px;">' + (fetchers || '<span class="text-muted">—</span>') + '</td>'
        + '<td>' + ovr + '</td>'
        + '</tr>';
    });
    $('#tbl-ss-routes tbody').html(tbody || '<tr><td colspan="12" class="text-center text-muted">No routes match.</td></tr>');
  }

  $('#ssr-status-filter').on('change', renderSsRoutes);
  $('#btn-ssr-refresh').on('click', loadSsRoutes);

  $(document).on('change', '.ssr-override', function () {
    var $s = $(this);
    var url = '/lcr/stirshaken-routes/' + $s.data('carrier') + '/' + encodeURIComponent($s.data('ocn'));
    jsonFetch(url, { method: 'PUT', body: JSON.stringify({ override: $s.val() || null }) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); loadSsRoutes(); return; }
        var row = ssRoutes.find(function (x) {
          return x.carrier_id === $s.data('carrier') && String(x.ocn) === String($s.data('ocn'));
        });
        if (row) row.override = $s.val() || null;
        showAlert('Override saved. Takes effect on the next minute\'s evaluation.');
      });
  });

  /* ════════════════════════════════════════════════════════════════════════
     OCN RATES
  ════════════════════════════════════════════════════════════════════════ */
  var ocnRates = [];

  function buildOcnrCarrierOptions(selId, selectedId) {
    var $sel = $(selId).empty();
    carriers.forEach(function (c) {
      var opt = $('<option>').val(c.id).text(c.name);
      if (selectedId && c.id === parseInt(selectedId)) opt.prop('selected', true);
      $sel.append(opt);
    });
  }

  function loadOcnRates() {
    return jsonFetch('/lcr/ocn-rates').then(function (resp) {
      if (!resp.success) { showAlert('Error loading OCN rates: ' + resp.error, 'danger'); return; }
      ocnRates = resp.data;
      renderOcnRates();
    });
  }

  function renderOcnRates() {
    var tbody = '';
    ocnRates.forEach(function (r) {
      var typeLabel = r.match_type === 'spid' ? 'SPID' : 'OCN';
      tbody += '<tr>'
        + '<td>' + r.id + '</td>'
        + '<td>' + r.carrier_name + '</td>'
        + '<td><span class="badge text-bg-secondary">' + typeLabel + '</span></td>'
        + '<td><code>' + r.ocn + '</code></td>'
        + '<td>' + r.rate.toFixed(6) + '</td>'
        + '<td>' + (r.enabled
            ? '<span class="badge text-bg-success">Yes</span>'
            : '<span class="badge text-bg-secondary">No</span>') + '</td>'
        + '<td class="text-end">'
          + '<button class="btn btn-sm btn-outline-secondary btn-ocnr-edit" data-id="' + r.id + '"><i class="ti ti-pencil"></i></button> '
          + '<button class="btn btn-sm btn-danger btn-ocnr-delete" data-id="' + r.id + '"><i class="ti ti-trash"></i></button>'
        + '</td>'
        + '</tr>';
    });
    $('#tbl-ocn-rates tbody').html(tbody || '<tr><td colspan="7" class="text-center text-muted">No OCN rates configured.</td></tr>');
  }

  /* add */
  $('#btn-add-ocn-rate').on('click', function () {
    loadCarriers(function () {
      buildOcnrCarrierOptions('#ora-carrier');
      $('#ora-ocn,#ora-rate').val('');
      $('#ora-match-type').val('ocn');
      setToggleVal('ora-enabled', true);
      $('#modal-ocnr-add').modal('show');
    });
  });

  $('#btn-ocnr-add-save').on('click', function () {
    var ocn  = $('#ora-ocn').val().trim();
    var rate = $('#ora-rate').val().trim();
    if (!ocn)  { showAlert('OCN/SPID value is required', 'warning'); return; }
    if (!rate) { showAlert('Rate is required', 'warning'); return; }
    var payload = {
      carrier_id: $('#ora-carrier').val(),
      match_type: $('#ora-match-type').val(),
      ocn:        ocn,
      rate:       parseFloat(rate),
      enabled:    getToggleVal('ora-enabled')
    };
    jsonFetch('/lcr/ocn-rates', { method: 'POST', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-ocnr-add').modal('hide');
        loadOcnRates();
        showAlert(r.synced ? 'OCN rate added and synced.' : 'OCN rate added, but sync failed: ' + r.sync_detail, r.synced ? 'success' : 'warning');
      });
  });

  /* edit */
  $(document).on('click', '.btn-ocnr-edit', function () {
    var id = parseInt($(this).data('id'));
    loadCarriers(function () {
      var r = ocnRates.find(function (x) { return x.id === id; });
      if (!r) { loadOcnRates(); return; }
      buildOcnrCarrierOptions('#ore-carrier', r.carrier_id);
      $('#ore-id').val(r.id);
      $('#ore-match-type').val(r.match_type || 'ocn');
      $('#ore-ocn').val(r.ocn);
      $('#ore-rate').val(r.rate);
      setToggleVal('ore-enabled', !!r.enabled);
      $('#modal-ocnr-edit').modal('show');
    });
  });

  $('#btn-ocnr-edit-save').on('click', function () {
    var id   = $('#ore-id').val();
    var ocn  = $('#ore-ocn').val().trim();
    var rate = $('#ore-rate').val().trim();
    if (!ocn)  { showAlert('OCN/SPID value is required', 'warning'); return; }
    if (!rate) { showAlert('Rate is required', 'warning'); return; }
    var payload = {
      carrier_id: $('#ore-carrier').val(),
      match_type: $('#ore-match-type').val(),
      ocn:        ocn,
      rate:       parseFloat(rate),
      enabled:    getToggleVal('ore-enabled')
    };
    jsonFetch('/lcr/ocn-rates/' + id, { method: 'PUT', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-ocnr-edit').modal('hide');
        loadOcnRates();
        showAlert(r.synced ? 'OCN rate updated and synced.' : 'OCN rate updated, but sync failed: ' + r.sync_detail, r.synced ? 'success' : 'warning');
      });
  });

  /* delete */
  $(document).on('click', '.btn-ocnr-delete', function () {
    var id = parseInt($(this).data('id'));
    var r = ocnRates.find(function (x) { return x.id === id; });
    if (!r) return;
    $('#ord-id').val(r.id);
    $('#ord-type').text(r.match_type === 'spid' ? 'SPID' : 'OCN');
    $('#ord-ocn').text(r.ocn);
    $('#ord-carrier').text(r.carrier_name);
    $('#modal-ocnr-delete').modal('show');
  });

  $('#btn-ocnr-delete-confirm').on('click', function () {
    var id = $('#ord-id').val();
    jsonFetch('/lcr/ocn-rates/' + id, { method: 'DELETE' })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-ocnr-delete').modal('hide');
        loadOcnRates();
        showAlert(r.synced ? 'OCN rate deleted and synced.' : 'OCN rate deleted, but sync failed: ' + r.sync_detail, r.synced ? 'success' : 'warning');
      });
  });

  /* ════════════════════════════════════════════════════════════════════════
     CALL QUALITY FLAGS
  ════════════════════════════════════════════════════════════════════════ */
  var qualityFlags  = [];
  var qMediaLabels  = {};   // ip/CIDR → label, fetched from enhanced-cdr endpoint

  function fetchQualityMediaLabels(callback) {
    $.ajax({
      type: 'GET',
      url: window.location.origin + '/enhanced-cdrs/media-labels',
      dataType: 'json',
      success:  function (r) { qMediaLabels = r.data || {}; if (callback) callback(); },
      error:    function ()  { if (callback) callback(); }
    });
  }

  function _qIpToInt(ip) {
    return ip.split('.').reduce(function (a, o) { return (a << 8) | parseInt(o, 10); }, 0) >>> 0;
  }
  function _qLookupLabel(ip) {
    if (qMediaLabels.hasOwnProperty(ip)) return qMediaLabels[ip];
    var best = null, bestLen = -1;
    Object.keys(qMediaLabels).forEach(function (key) {
      if (key.indexOf('/') === -1) return;
      var parts  = key.split('/');
      var prefix = parseInt(parts[1], 10);
      var mask   = prefix === 0 ? 0 : prefix === 32 ? 0xFFFFFFFF : (~(0xFFFFFFFF >>> prefix)) >>> 0;
      if (prefix > bestLen && (_qIpToInt(ip) & mask) === (_qIpToInt(parts[0]) & mask)) {
        best = qMediaLabels[key]; bestLen = prefix;
      }
    });
    return best;
  }

  var REASON_LABELS = {
    slow_183:          '<span class="badge text-bg-warning">slow_183</span>',
    multiple_183:      '<span class="badge text-bg-info">multiple_183</span>',
    slow_answer:       '<span class="badge text-bg-warning">slow_answer</span>',
    high_pdd:          '<span class="badge text-bg-warning">high_pdd</span>',
    short_call:        '<span class="badge text-bg-info">short_call</span>',
    early_disconnect:  '<span class="badge text-bg-danger">early_disconnect</span>',
    no_early_media:    '<span class="badge text-bg-info">no_early_media</span>',
    excessive_reinvite:'<span class="badge text-bg-warning">excessive_reinvite</span>',
    asr_degradation:   '<span class="badge text-bg-danger">asr_degradation</span>',
    pdd_regression:    '<span class="badge text-bg-warning">pdd_regression</span>',
    combined:          '<span class="badge text-bg-danger">combined</span>',
    manual:            '<span class="badge text-bg-secondary">manual</span>'
  };

  function buildQualityCarrierOptions(selector, selectedId) {
    var $sel = $(selector).empty();
    carriers.forEach(function (c) {
      var opt = $('<option>').val(c.id).text(c.name + ' (gw ' + c.gwgroupid + ')');
      if (selectedId && c.id === parseInt(selectedId)) opt.prop('selected', true);
      $sel.append(opt);
    });
  }

  function populateQualityCarrierFilter() {
    var $sel = $('#quality-filter-carrier');
    var prev = $sel.val();
    $sel.find('option:not(:first-child)').remove();
    carriers.forEach(function (c) {
      $sel.append($('<option>').val(c.id).text(c.name));
    });
    if (prev) $sel.val(prev);
  }

  function loadQualityFlags() {
    populateQualityCarrierFilter();
    return jsonFetch('/lcr/quality').then(function (resp) {
      if (!resp.success) { showAlert('Error loading quality flags: ' + resp.error, 'danger'); return; }
      qualityFlags = resp.data;
      fetchQualityMediaLabels(renderQualityFlags);
    });
  }

  function loadArchivedQualityFlags() {
    return jsonFetch('/lcr/quality/archive').then(function (resp) {
      if (!resp.success) { return; }
      var rows = resp.data;
      var $badge = $('#quality-archive-count');
      if (rows.length) {
        $badge.text(rows.length).show();
      } else {
        $badge.hide();
      }
      var tbody = rows.map(function (a) {
        return '<tr>'
          + '<td>' + esc(a.phone_number || a.lrn) + '</td>'
          + '<td class="text-muted" style="font-size:0.9em;">' + esc(a.lrn) + '</td>'
          + '<td>' + esc(a.carrier_name) + '</td>'
          + '<td><span class="badge text-bg-secondary">' + esc(a.reason_code) + '</span></td>'
          + '<td>' + a.flag_count + '</td>'
          + '<td>' + esc(a.updated_at) + '</td>'
          + '<td class="text-muted" style="font-size:0.9em;">' + esc(a.archived_at) + '</td>'
          + '</tr>';
      }).join('');
      $('#tbl-quality-archive tbody').html(
        tbody || '<tr><td colspan="7" class="text-center text-muted">No archived flags.</td></tr>'
      );
    });
  }

  function renderQualityFlags() {
    var ocnFilter        = ($('#quality-filter-ocn').val()          || '').trim().toUpperCase();
    var carrierFilter    = ($('#quality-filter-carrier').val()      || '');
    var mediaLabelFilter = ($('#quality-filter-media-label').val()  || '').trim().toLowerCase();
    var visible = qualityFlags.filter(function (q) {
      if (ocnFilter     && (q.ocn || '').toUpperCase().indexOf(ocnFilter) === -1) return false;
      if (carrierFilter && String(q.carrier_id) !== carrierFilter) return false;
      if (mediaLabelFilter) {
        var ips = (q.media_ip || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
        var hasMatch = ips.some(function (ip) {
          return (_qLookupLabel(ip) || '').toLowerCase().indexOf(mediaLabelFilter) !== -1;
        });
        if (!hasMatch) return false;
      }
      return true;
    });

    var tbody = '';
    visible.forEach(function (q) {
      var reasonLabel = REASON_LABELS[q.reason_code] || '<span class="badge text-bg-secondary">' + esc(q.reason_code) + '</span>';
      var rawLrn   = q.lrn          || '';
      var rawPhone = q.phone_number  || '';
      var rawUuid  = q.call_id       || '';
      var rawOcn   = q.ocn           || '';
      // Carrier link → carrier stats filtered to this carrier (opens in new tab)
      var carrierLink = q.gwgroupid
        ? '<a href="/carrier-stats?carrier=' + encodeURIComponent(q.carrier_name) + '" target="_blank" title="View carrier record">'
            + esc(q.carrier_name) + ' <i class="ti ti-share" style="font-size:0.8em;"></i></a>'
        : esc(q.carrier_name);
      // Media IP — show labeled IP(s) with a link to the Carrier Records page for this group
      var mediaCell = '<span class="text-muted">—</span>';
      if (q.media_ip) {
        var ips = q.media_ip.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
        var parts = ips.map(function (ip) {
          var lbl = _qLookupLabel(ip);
          return lbl ? esc(lbl) + ' <small class="text-muted">(' + esc(ip) + ')</small>' : esc(ip);
        });
        var recordsUrl = q.gwgroupid
          ? '/enhanced-cdrs?gwgroupid=' + encodeURIComponent(q.gwgroupid)
          : '/enhanced-cdrs';
        mediaCell = parts.join('<br>')
          + ' <a href="' + recordsUrl + '" target="_blank" title="Open Carrier Records">'
          + '<i class="ti ti-list-details" style="font-size:0.85em;"></i></a>';
      }
      tbody += '<tr>'
        + '<td><input type="checkbox" class="chk-quality-row" data-id="' + q.id + '"></td>'
        + '<td><code>' + (esc(rawPhone) || '<span class="text-muted">—</span>') + '</code></td>'
        + '<td><code>' + esc(rawLrn) + '</code></td>'
        + '<td><code>' + (esc(rawOcn) || '<span class="text-muted">—</span>') + '</code></td>'
        + '<td style="white-space:nowrap;">'
            + (rawUuid
                ? '<code style="font-size:0.85em;">' + esc(rawUuid.substring(0, 8)) + '&hellip;</code>'
                  + ' <button class="btn-copy-uuid" data-uuid="' + esc(rawUuid) + '" title="' + esc(rawUuid) + '"'
                  + ' style="background:none;border:none;padding:0 2px;cursor:pointer;color:var(--bs-secondary-color);font-size:0.85em;">'
                  + '<i class="ti ti-copy"></i></button>'
                : '<span class="text-muted">—</span>')
            + '</td>'
        + '<td>' + carrierLink + '</td>'
        + '<td>' + reasonLabel + '</td>'
        + '<td style="min-width:260px;max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + esc(q.description || '') + '">'
            + (esc(q.description) || '<span class="text-muted">—</span>') + '</td>'
        + '<td>' + mediaCell + '</td>'
        + '<td><span class="badge text-bg-secondary">' + q.flag_count + '</span></td>'
        + '<td><small>' + (q.updated_at || '—') + '</small></td>'
        + '<td>' + (q.enabled
            ? '<span class="badge text-bg-success">Yes</span>'
            : '<span class="badge text-bg-secondary">No</span>') + '</td>'
        + '<td class="text-end">'
          + '<button class="btn btn-sm btn-outline-secondary btn-quality-edit" data-id="' + q.id + '"><i class="ti ti-pencil"></i></button> '
          + '<button class="btn btn-sm btn-danger btn-quality-delete" data-id="' + q.id + '"><i class="ti ti-trash"></i></button>'
        + '</td>'
        + '</tr>';
    });
    $('#tbl-quality tbody').html(tbody || '<tr><td colspan="13" class="text-center text-muted">No quality flags. Flags are auto-created when 183+SDP is slow, PDD is high, multiple SDPs arrive, or answered calls end in under 60 seconds.</td></tr>');
    // Reset master checkbox and bulk action buttons on re-render
    $('#chk-quality-all').prop({checked: false, indeterminate: false});
    $('#btn-archive-selected-quality').hide();
    $('#btn-delete-selected-quality').hide();
  }

  /* Copy full UUID to clipboard */
  $(document).on('click', '.btn-copy-uuid', function () {
    var uuid = $(this).data('uuid');
    var $btn = $(this);
    navigator.clipboard.writeText(uuid).then(function () {
      var $icon = $btn.find('.ti');
      $icon.removeClass('ti-copy').addClass('ti-check');
      setTimeout(function () {
        $icon.removeClass('ti-check').addClass('ti-copy');
      }, 1500);
    });
  });

  /* OCN / carrier / media label filter inputs */
  $(document).on('input', '#quality-filter-ocn', renderQualityFlags);
  $(document).on('change', '#quality-filter-carrier', renderQualityFlags);
  $(document).on('input', '#quality-filter-media-label', renderQualityFlags);

  /* master checkbox — select / deselect all rows */
  $(document).on('change', '#chk-quality-all', function () {
    var checked = $(this).prop('checked');
    $('.chk-quality-row').prop('checked', checked);
    var any = checked && $('.chk-quality-row').length > 0;
    $('#btn-archive-selected-quality').toggle(any);
    $('#btn-delete-selected-quality').toggle(any);
  });

  /* per-row checkbox — update master + bulk button visibility */
  $(document).on('change', '.chk-quality-row', function () {
    var total      = $('.chk-quality-row').length;
    var numChecked = $('.chk-quality-row:checked').length;
    $('#chk-quality-all')
      .prop('checked',       numChecked === total)
      .prop('indeterminate', numChecked > 0 && numChecked < total);
    $('#btn-archive-selected-quality').toggle(numChecked > 0);
    $('#btn-delete-selected-quality').toggle(numChecked > 0);
  });

  /* bulk archive — moves rows to archive table, preserving updated_at */
  $('#btn-archive-selected-quality').on('click', function () {
    var ids = $('.chk-quality-row:checked').map(function () {
      return parseInt($(this).data('id'));
    }).get();
    if (!ids.length) return;
    if (!confirm('Archive ' + ids.length + ' selected quality flag' + (ids.length > 1 ? 's' : '') + '? Last-flagged dates will be preserved.')) return;
    jsonFetch('/lcr/quality/bulk-archive', { method: 'POST', body: JSON.stringify({ ids: ids }) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        loadQualityFlags();
        loadArchivedQualityFlags();
        showAlert(r.archived + ' quality flag' + (r.archived > 1 ? 's' : '') + ' archived.');
      });
  });

  /* bulk delete — confirmed via inline confirm, no extra modal */
  $('#btn-delete-selected-quality').on('click', function () {
    var ids = $('.chk-quality-row:checked').map(function () {
      return parseInt($(this).data('id'));
    }).get();
    if (!ids.length) return;
    if (!confirm('Delete ' + ids.length + ' selected quality flag' + (ids.length > 1 ? 's' : '') + '?')) return;
    jsonFetch('/lcr/quality/bulk-delete', { method: 'POST', body: JSON.stringify({ ids: ids }) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        loadQualityFlags();
        showAlert(r.deleted + ' quality flag' + (r.deleted > 1 ? 's' : '') + ' deleted.');
      });
  });

  /* analyze */
  $('#btn-analyze-quality').on('click', function () {
    var $btn = $(this).prop('disabled', true).text('Analyzing…');
    jsonFetch('/lcr/quality/analyze', { method: 'POST' })
      .then(function (r) {
        $btn.prop('disabled', false).html('<i class="ti ti-chart-bar"></i> Analyze Now');
        if (!r.success) { showAlert('Analysis error: ' + r.error, 'danger'); return; }
        var msg = 'Analysis complete. ';
        if (r.total === 0) {
          msg += 'No new issues found.';
        } else {
          msg += r.total + ' issue(s) flagged: '
            + r.flagged.asr_degradation.length + ' ASR degradation, '
            + r.flagged.pdd_regression.length + ' PDD regression.';
        }
        showAlert(msg, r.total > 0 ? 'warning' : 'success');
        loadQualityFlags();
      })
      .catch(function () {
        $btn.prop('disabled', false).html('<i class="ti ti-chart-bar"></i> Analyze Now');
        showAlert('Analysis request failed', 'danger');
      });
  });

  /* add */
  $('#btn-add-quality').on('click', function () {
    loadCarriers(function () {
      buildQualityCarrierOptions('#qa-carrier');
      $('#qa-lrn,#qa-desc').val('');
      $('#qa-reason').val('manual');
      setToggleVal('qa-enabled', true);
      $('#modal-quality-add').modal('show');
    });
  });

  $('#btn-quality-add-save').on('click', function () {
    var lrn = $('#qa-lrn').val().trim();
    if (!lrn) { showAlert('LRN is required', 'warning'); return; }
    var payload = {
      lrn:         lrn,
      carrier_id:  $('#qa-carrier').val(),
      reason_code: $('#qa-reason').val(),
      description: $('#qa-desc').val().trim(),
      enabled:     getToggleVal('qa-enabled')
    };
    jsonFetch('/lcr/quality', { method: 'POST', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-quality-add').modal('hide');
        loadQualityFlags();
        showAlert('Quality flag added.');
      });
  });

  /* edit */
  $(document).on('click', '.btn-quality-edit', function () {
    var id = parseInt($(this).data('id'));
    var q = qualityFlags.find(function (x) { return x.id === id; });
    if (!q) { loadQualityFlags(); return; }
    $('#qe-id').val(q.id);
    $('#qe-lrn').val(q.lrn);
    $('#qe-carrier').val(q.carrier_name);
    $('#qe-reason').val(q.reason_code);
    $('#qe-desc').val(q.description);
    setToggleVal('qe-enabled', !!q.enabled);
    $('#modal-quality-edit').modal('show');
  });

  $('#btn-quality-edit-save').on('click', function () {
    var id = $('#qe-id').val();
    var payload = {
      reason_code: $('#qe-reason').val(),
      description: $('#qe-desc').val().trim(),
      enabled:     getToggleVal('qe-enabled')
    };
    jsonFetch('/lcr/quality/' + id, { method: 'PUT', body: JSON.stringify(payload) })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-quality-edit').modal('hide');
        loadQualityFlags();
        showAlert('Quality flag updated.');
      });
  });

  /* delete */
  $(document).on('click', '.btn-quality-delete', function () {
    var id = parseInt($(this).data('id'));
    var q = qualityFlags.find(function (x) { return x.id === id; });
    if (!q) return;
    $('#qd-id').val(q.id);
    $('#qd-lrn').text(q.lrn);
    $('#qd-carrier').text(q.carrier_name);
    $('#modal-quality-delete').modal('show');
  });

  $('#btn-quality-delete-confirm').on('click', function () {
    var id = $('#qd-id').val();
    jsonFetch('/lcr/quality/' + id, { method: 'DELETE' })
      .then(function (r) {
        if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
        $('#modal-quality-delete').modal('hide');
        loadQualityFlags();
        showAlert('Quality flag deleted.');
      });
  });

  /* ════════════════════════════════════════════════════════════════════════
     SETTINGS
  ════════════════════════════════════════════════════════════════════════ */
  function loadSettings() {
    return jsonFetch('/lcr/settings').then(function (resp) {
      if (!resp.success) return;
      var s = resp.data;
      if (s.lrn_api_url)   $('#s-lrn-api-url').val(s.lrn_api_url);
      if (s.lrn_api_key)   $('#s-lrn-api-key').val(s.lrn_api_key);
      if (s.lrn_cache_ttl) $('#s-lrn-cache-ttl').val(s.lrn_cache_ttl);
      setToggleVal('s-lrn-enabled', s.lrn_enabled === '1' || s.lrn_enabled === 'true');
    });
  }

  $('#btn-save-settings').on('click', function () {
    jsonFetch('/lcr/settings', {
      method: 'POST',
      body: JSON.stringify({
        lrn_api_url:   $('#s-lrn-api-url').val().trim(),
        lrn_api_key:   $('#s-lrn-api-key').val().trim(),
        lrn_cache_ttl: $('#s-lrn-cache-ttl').val(),
        lrn_enabled:   getToggleVal('s-lrn-enabled') ? '1' : '0'
      })
    }).then(function (r) {
      if (!r.success) { showAlert('Error: ' + r.error, 'danger'); return; }
      showAlert('Settings saved.');
    });
  });

  $('#btn-lrn-test').on('click', function () {
    var did = $('#lrn-test-did').val().trim();
    var ani = $('#lrn-test-ani').val().trim() || did;
    if (!did) { showAlert('Enter a DID to look up', 'warning'); return; }
    $('#btn-lrn-test').prop('disabled', true).text('Looking up…');
    jsonFetch('/lcr/lrn_lookup?number=' + encodeURIComponent(did) + '&ani=' + encodeURIComponent(ani))
      .then(function (resp) {
        $('#btn-lrn-test').prop('disabled', false).text('Lookup');
        $('#lrn-test-result').show();
        $('#lrn-test-output').text(
          resp.success ? JSON.stringify(resp.data, null, 2) : 'Error: ' + resp.error
        );
      }).catch(function (e) {
        $('#btn-lrn-test').prop('disabled', false).text('Lookup');
        $('#lrn-test-result').show();
        $('#lrn-test-output').text('Request failed: ' + e);
      });
  });


  /* ════════════════════════════════════════════════════════════════════════
     SYNC TO KAMAILIO
  ════════════════════════════════════════════════════════════════════════ */
  $('#btn-sync-kamailio').on('click', function () {
    var $btn = $(this);
    var $res = $('#sync-result');

    $btn.prop('disabled', true).html('<span class="spinner-border spinner-border-sm"></span> Syncing…');
    $res.hide().removeClass('alert-success alert-danger alert-warning');

    fetch('/lcr/sync', { method: 'POST', headers: { 'Content-Type': 'application/json' } })
      .then(function (r) { return r.json(); })
      .then(function (resp) {
        $btn.prop('disabled', false).html('<i class="ti ti-refresh"></i> Sync to Kamailio');
        if (!resp.success) {
          $res.addClass('alert-danger')
              .html('<strong>Sync failed:</strong> ' + esc(resp.error))
              .show();
          return;
        }
        var reloadLine = resp.htable_reloaded
          ? '<span class="text-success"><i class="ti ti-check"></i> Htable reloaded in Kamailio.</span>'
          : '<span class="text-warning"><i class="ti ti-alert-triangle"></i> '
            + esc(resp.reload_message) + ' — click <strong>Reload</strong> in the top bar.</span>';
        var html = '<strong><i class="ti ti-circle-check"></i> Sync complete.</strong><br>'
          + resp.synced_prefixes + ' NPA prefixes written to <code>dsip_lcr</code> &nbsp;|&nbsp; '
          + resp.dr_rules_created + ' LCR route(s) created &nbsp;|&nbsp; '
          + 'Carriers: ' + resp.carriers_used.map(function(n){ return '<em>'+esc(n)+'</em>'; }).join(', ')
          + '<br>' + reloadLine;
        $res.addClass(resp.htable_reloaded ? 'alert-success' : 'alert-warning')
            .html(html)
            .show();
      })
      .catch(function (e) {
        $btn.prop('disabled', false).html('<i class="ti ti-refresh"></i> Sync to Kamailio');
        $res.addClass('alert-danger')
            .html('<strong>Request failed:</strong> ' + e)
            .show();
      });
  });

  /* ════════════════════════════════════════════════════════════════════════
     COST LOOKUP
  ════════════════════════════════════════════════════════════════════════ */

  function dosCostLookup() {
    var num = $('#cost-number').val().trim();
    var ani = $('#cost-ani').val().trim();
    if (!num) { showAlert('Enter a destination number', 'warning'); return; }

    var $btn  = $('#btn-cost-lookup').prop('disabled', true).html('<span class="spinner-border spinner-border-sm"></span> Looking up…');
    var $res  = $('#cost-result').hide();
    var $sum  = $('#cost-summary').empty();
    var $tbody = $('#tbl-cost-carriers tbody').empty();

    var url = '/lcr/cost?number=' + encodeURIComponent(num);
    if (ani) url += '&ani=' + encodeURIComponent(ani);

    jsonFetch(url)
      .then(function (resp) {
        $btn.prop('disabled', false).html('<i class="ti ti-search"></i> Lookup Cost');

        if (!resp.success) {
          showAlert('Lookup failed: ' + esc(resp.error), 'danger');
          return;
        }

        var d = resp.data;
        var summaryHtml = '';

        // Dialed / LRN line
        summaryHtml += '<strong>Dialed:</strong> <code>' + esc(d.dialed) + '</code>';
        if (d.lrn && d.lrn !== d.dialed) {
          summaryHtml += ' &nbsp;&rarr;&nbsp; <strong>LRN:</strong> <code>' + esc(d.lrn) + '</code>'
            + ' <span class="badge text-bg-info">LNP</span>';
          if (d.lrn !== d.route_number) {
            summaryHtml += ' (routing on <code>' + esc(d.route_number) + '</code>)';
          }
        }
        if (d.ani) {
          var rateType = d.intrastate === true ? '<span class="badge text-bg-success">Intrastate</span>'
                       : d.intrastate === false ? '<span class="badge text-bg-secondary">Interstate</span>'
                       : '';
          summaryHtml += ' &nbsp;&bull;&nbsp; <strong>ANI:</strong> <code>' + esc(d.ani) + '</code> ' + rateType;
        }
        summaryHtml += '<br>';

        // Recipient carrier / OCN (from LNP dip)
        if (d.recipient_ocn || d.recipient_carrier) {
          summaryHtml += '<strong>Recipient carrier:</strong> ';
          if (d.recipient_carrier) summaryHtml += esc(d.recipient_carrier) + ' ';
          if (d.recipient_ocn) summaryHtml += '<code>OCN&nbsp;' + esc(d.recipient_ocn) + '</code>';
          summaryHtml += '<br>';
        }

        // Override notice
        if (d.override) {
          summaryHtml += '<span class="badge text-bg-warning">Override</span> '
            + esc(d.override.override_type.toUpperCase()) + ' match: routing forced to '
            + '<strong>' + esc(d.override.carrier) + '</strong><br>';
        }

        // Winner
        if (d.winner) {
          if (d.winner.rate !== null && d.winner.rate !== undefined) {
            summaryHtml += '<span class="winner-badge"><strong>Winner:</strong> '
              + esc(d.winner.carrier) + ' &mdash; '
              + '<span class="text-success">$' + parseFloat(d.winner.rate).toFixed(6) + '/min</span>'
              + ' <small class="text-muted">(prefix <code>' + esc(d.winner.dest_code) + '</code>)</small></span>';
          } else {
            summaryHtml += '<span class="winner-badge"><strong>Winner:</strong> '
              + esc(d.winner.carrier) + ' <span class="badge text-bg-warning">override – rate N/A</span></span>';
          }
        } else {
          summaryHtml += '<span class="cost-no-route"><strong>No route found</strong> — no carrier has a matching prefix.</span>';
        }

        $sum.html(summaryHtml);

        // Carrier table — show inter/intra columns; highlight applicable rate
        if (d.all_carriers && d.all_carriers.length) {
          d.all_carriers.forEach(function (c, i) {
            var interTd = '$' + parseFloat(c.inter_rate).toFixed(6);
            var intraTd = c.intra_rate != null ? '$' + parseFloat(c.intra_rate).toFixed(6) : '<span class="text-muted">—</span>';
            var appTd;
            if (d.intrastate === true) {
              appTd = '<strong class="text-success">$' + parseFloat(c.intra_rate != null ? c.intra_rate : c.inter_rate).toFixed(6) + '</strong> <span class="badge text-bg-success">intra</span>';
            } else if (d.intrastate === false) {
              appTd = '<strong class="text-success">$' + parseFloat(c.inter_rate).toFixed(6) + '</strong> <span class="badge text-bg-secondary">inter</span>';
            } else {
              appTd = '<span class="text-muted">provide ANI</span>';
            }
            var statusBadges = '';
            if (c.excluded) statusBadges += ' <span class="badge text-bg-danger" title="Carrier excluded for this OCN">Excluded</span>';
            if (c.quality_flagged) statusBadges += ' <span class="badge text-bg-warning" title="Active quality flag for this LRN">Quality Flag</span>';
            var rowClass = c.excluded || c.quality_flagged ? ' class="table-danger"'
                         : i === 0 ? ' class="table-success"' : '';
            $tbody.append(
              '<tr' + rowClass + '>'
              + '<td>' + (i + 1) + '</td>'
              + '<td>' + esc(c.carrier) + statusBadges + '</td>'
              + '<td><code>' + esc(c.dest_code) + '</code></td>'
              + '<td>' + interTd + '</td>'
              + '<td>' + intraTd + '</td>'
              + '<td>' + appTd + '</td>'
              + '</tr>'
            );
          });
        } else if (!d.override) {
          $tbody.append('<tr><td colspan="6" class="text-center text-muted">No carrier rates found for this prefix.</td></tr>');
        }

        $res.show();
      })
      .catch(function (e) {
        $btn.prop('disabled', false).html('<i class="ti ti-search"></i> Lookup Cost');
        showAlert('Request failed: ' + e, 'danger');
      });
  }

  $('#btn-cost-lookup').on('click', dosCostLookup);
  $('#cost-number, #cost-ani').on('keypress', function (e) {
    if (e.which === 13) { dosCostLookup(); }
  });


  /* ── init ───────────────────────────────────────────────────────────────── */
  $(document).ready(function () {
    // Show/hide the reply-code dropdown whenever the user flips a stop-on-failure toggle.
    // bootstrap5-toggle dispatches a bubbling native 'change' event on user interaction
    // (but not when setToggleVal() sets `checked` programmatically; the modal-open
    // handlers set the reply group's visibility themselves).
    function wireStopReplyToggle(stopId, groupId, replyId) {
      $('#' + stopId).on('change', function () {
        if (this.checked) { $('#' + groupId).show(); }
        else { $('#' + groupId).hide(); $('#' + replyId).val(''); }
      });
    }
    wireStopReplyToggle('oa-stop', 'oa-reply-group', 'oa-reply');
    wireStopReplyToggle('oe-stop', 'oe-reply-group', 'oe-reply');

    // Build the .lcr-toggle switches once their modal / tab pane is visible.
    $('.modal').on('shown.bs.modal', function () { initToggles(this); });
    $('a[href="#tab-settings"]').on('shown.bs.tab', function () { initToggles('#tab-settings'); });

    // Initialize the server-side rate deck DataTable immediately (it self-loads).
    initRatedeckDT();

    // Load carriers (and chain overrides after), and quality flags independently.
    // Quality flags must NOT be chained as a loadCarriers callback: renderCarriers()
    // re-initialises the carriers DataTable, which throws when #tbl-carriers is in a
    // hidden tab pane (display:none), preventing the callback from ever running.
    loadCarriers(function () { loadOverrides(); });
    loadQualityFlags();
    loadSettings();

    // Tab switches: rate deck just reloads its DT; others refresh data.
    $('a[href="#tab-ratedeck"]').on('shown.bs.tab', function () {
      loadCarriers();          // refresh carrier filter dropdown
      loadRatedeck();          // trigger DT ajax.reload
    });
    $('a[href="#tab-overrides"]').on('shown.bs.tab',   function () { loadCarriers(loadOverrides); });
    $('a[href="#tab-exclusions"]').on('shown.bs.tab',  function () { loadCarriers(loadExclusions); });
    $('a[href="#tab-ocn-rates"]').on('shown.bs.tab',   function () { loadCarriers(loadOcnRates); });
    $('a[href="#tab-quality"]').on('shown.bs.tab',     function () { loadCarriers(); loadQualityFlags(); loadArchivedQualityFlags(); });
    $('a[href="#tab-ss-routes"]').on('shown.bs.tab',   function () { loadSsRoutes(); });
    $('a[href="#tab-settings"]').on('shown.bs.tab',    function () { loadSettings(); });
  });

})(window, document);
