;(function (window, document) {
  'use strict';

  // throw an error if required globals not defined
  if (typeof API_BASE_URL === "undefined") {
    throw new Error("API_BASE_URL is required and is not defined");
  }
  if (typeof delayedCallback === "undefined") {
    throw new Error("delayedCallback() is required and is not defined");
  }

  // globals for this script
  var epgroup_select = $("#endpointgroups");
  var loading_spinner = $('#loading-spinner');
  var showallcalls_inp = $('#toggle_completed_calls');
  var cdr_table = null;

  /**
   * Show a spinner while loading
   * @param isLoading {boolean}
   */
  function changeLoadingState(isLoading) {
    if (isLoading) {
      loading_spinner.removeClass('d-none');
    }
    else {
      loading_spinner.addClass('d-none');
    }
  }

  function getFilteredCdrIds() {
    var value = $('#cdrs').DataTable().columns( { search: 'applied' } ).data()[0];
    // Check if values were selected using the search  field. 
    if (value != ",") {
    	return value;
    }
    else {
	    return '';
    }
  }

  /**
   * Homer web UI base URL from settings.HOMER_UI_URL, or null when unset or not http(s)
   * @returns {URL|null}
   */
  function homerBaseUrl() {
    if (!window.HOMER_UI_URL) {
      return null;
    }
    try {
      var base = new URL(window.HOMER_UI_URL);
      return (base.protocol === "https:" || base.protocol === "http:") ? base : null;
    } catch (e) {
      return null;
    }
  }

  /**
   * Render the Call ID as a link to the call in Homer (opens in a new tab)
   * The window runs from 60 s before the call start (call_start_epoch, sent by
   * the API because call_start_time has no time zone) to 60 s after its end;
   * failed calls get 5 minutes. The link is built with the DOM, never by
   * concatenating HTML, so no setting or call ID can add markup.
   */
  function renderCallId(data, type, row) {
    if (type !== "display" || !data) {
      return data;
    }
    var text = $("<div>").text(data).html();
    var base = homerBaseUrl();
    var start = parseInt(row.call_start_epoch, 10);
    if (base === null || isNaN(start)) {
      return text;
    }
    var from = start * 1000;
    var duration = parseInt(row.call_duration, 10);
    var to = from + (isNaN(duration) || duration <= 0 ? 5 * 60 * 1000 : duration * 1000 + 60 * 1000);
    var url = new URL(base.toString());
    url.searchParams.set("call_id", data);
    url.searchParams.set("from", String(from - 60 * 1000));
    url.searchParams.set("to", String(to));
    var a = document.createElement("a");
    a.href = url.toString();
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = data;
    return a.outerHTML;
  }

  function loadCDRDataTable(gwgroupid) {
    changeLoadingState(true);

    // load CDR data
    if ($.fn.dataTable.isDataTable(cdr_table)) {
      // Clear the contents of the table
      // cdr_table.clear();
      // cdr_table.draw();
      cdr_table.ajax.url(API_BASE_URL + "cdrs/endpointgroups/" + gwgroupid);
      cdr_table.ajax.reload();
    }
    // datatable init
    else {
      cdr_table = $('#cdrs').DataTable({
        "pagingType": "full_numbers",
        "processing": false,
        "serverSide": true,
        "ajax": {
          "url": API_BASE_URL + "cdrs/endpointgroups/" + gwgroupid,
          "data": function (d) {
            d.nonCompletedCalls = showallcalls_inp.val() === '1';
          },
          "dataFilter": function (data) {
            if (data) {
              var json = jQuery.parseJSON(data);
              json.recordsTotal = json.total_rows;
              json.recordsFiltered = json.filtered_rows;
              return JSON.stringify(json);
            }

            return JSON.stringify({
              data: [],
              recordsTotal: 0,
              recordsFiltered: 0
            });
          }
        },
        "columns": [
          {"data": "cdr_id", "orderable": false},
          {"data": "call_start_time"},
          {"data": "call_duration"},
          {"data": "call_direction"},
          {"data": "src_gwgroupid", "visible": false, "searchable": false},
          {"data": "src_gwgroupname"},
          {"data": "dst_gwgroupid", "visible": false, "searchable": false},
          {"data": "dst_gwgroupname"},
          {"data": "src_username"},
          {"data": "dst_username"},
          {"data": "src_address"},
          {"data": "dst_address"},
          {"data": "call_id", "orderable": false, "className": "text-dim-dark", "render": renderCallId},
          {"data": "media_ip", "orderable": false}
        ],
        "order": [[1, 'desc']],
        "pageLength": 100
      });

      // make searchbox less spammy (DataTables 2 puts it in the table's
      // container, outside #cdrs, and binds it with jQuery: replace that)
      var searchbox = $(cdr_table.table().container()).find('.dt-search input');
      searchbox.off();
      searchbox.on('input', delayedCallback(
        function(ev) {
          cdr_table.search(this.value).draw();
        }, 500)
      );
    }

    changeLoadingState(false);
  }

  $(document).ready(function () {
    // get endpoint group data
    $.ajax({
      type: "GET",
      url: API_BASE_URL + "endpointgroups",
      dataType: "json",
      contentType: "application/json; charset=utf-8",
      success: function (response, textStatus, jqXHR) {
        for (var i = 0; i < response.data.length; i++) {
          epgroup_select.append("<option value='" + response.data[i].gwgroupid + "'>" + response.data[i].name + "</option>");
        }
      }
    })

    // default is enabled (bootstrap5-toggle auto-inits this visible checkbox on
    // window.load; set the checkbox state + fire change rather than calling the
    // removed jQuery .bootstrapToggle() plugin)
    showallcalls_inp.prop('checked', true).val(1).trigger('change');

    /* listener for completed calls toggle */
    showallcalls_inp.change(function() {
      var self = $(this);

      if (self.is(":checked") || self.prop("checked")) {
        self.val(1);
      }
      else {
        self.val(0);
      }
      loadCDRDataTable(epgroup_select.find('option:selected').val());
    });

    // change table when endpoint group selected
    epgroup_select.change(function () {
      loadCDRDataTable(epgroup_select.find('option:selected').val());
    })

    $('#downloadCDR').click(function () {
      var gwgroupid = $("#endpointgroups").val();
      window.location.href = API_BASE_URL + 'cdrs/endpointgroups/' + gwgroupid + '?type=csv&filter=' + getFilteredCdrIds().join(',');
    });

    
    // reload table when the refresh button is clicked
    $('#refreshCDR').click(function () {
      loadCDRDataTable(epgroup_select.find('option:selected').val());
    });
  });

})(window, document);
