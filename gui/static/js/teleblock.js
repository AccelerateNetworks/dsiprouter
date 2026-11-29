;(function (window, document) {
  'use strict';

  $(document).ready(function() {
    /* listener for teleblock toggle */
    $('#toggleTeleblock').change(function () {
      if ($(this).is(":checked") || $(this).prop("checked")) {
        $('#teleblockOptions').removeClass("d-none");
        $(this).val("1");
      }
      else {
        $('#teleblockOptions').addClass("d-none");
        $(this).val("0");
      }
    });
  });

})(window, document);
