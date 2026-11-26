#!/usr/bin/env bash
#
# Static regression check for two related config bugs that both manifest as a
# kamailio <core> "non existing right pvar" / lval_assign() failure:
#
#   1) route[SET_DST_MEDIA] in kamailio.cfg passing a $var(...) script var to
#      sdpops' sdp_transport(), which requires an AVP-class destination pvar.
#      Fixed in 8645fa17 ("Fix malformed or non AVP $var(src_media_tp)") by
#      switching to $avp(src_media_tp). If this regresses, sdp_transport()
#      logs "malformed or non AVP $var(...)", the transport pvar is never
#      populated, and $dlg_var(src_media_tp)/$dlg_var(dst_media_tp) end up
#      corrupting the rtpengine reflags string built in RTPENGINEOFFER /
#      RTPENGINEANSWER.
#
#   2) route[STIRSHAKEN_INBOUND] in stir-shaken.cfg decoding a JWT (Identity
#      header) segment with the standard-alphabet, padded s.decode.base64
#      transformation instead of the URL-safe, unpadded s.decode.base64urlt
#      (JWT compact serialization is base64url without padding per
#      RFC 7515/8225). This intermittently fails depending on the payload's
#      byte content, leaving $var(json_payload) unset and causing
#      jansson_get_field() to fail parsing an empty/garbage JSON string.
#
# This does not require a deployed dSIPRouter/Kamailio instance -- it is a
# static grep over the shipped configs, intended to catch a regression of
# either bug at review/CI time.

TESTING_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KAM_CFG="${KAM_CFG:-${TESTING_DIR}/../kamailio/configs/kamailio.cfg}"
STIR_SHAKEN_CFG="${STIR_SHAKEN_CFG:-${TESTING_DIR}/../kamailio/configs/stir-shaken.cfg}"

unitname="SET_DST_MEDIA / STIR-SHAKEN pvar regression check"
ret=0

# --- Check 1: sdp_transport() must be called with an AVP, not a script $var ---
if [ -f "$KAM_CFG" ]; then
    if awk '/^route\[SET_DST_MEDIA\]/{f=1} f{print} f&&/^}/{exit}' "$KAM_CFG" \
            | grep -Eq 'sdp_transport\(\s*"\$var\('; then
        echo "FAIL: kamailio.cfg route[SET_DST_MEDIA] passes \$var(...) to sdp_transport() -- must be \$avp(...) (regresses 8645fa17)"
        ret=1
    fi
else
    echo "SKIP: kamailio.cfg not found at $KAM_CFG"
fi

# --- Check 2: Identity header JWT segments must be decoded as base64url, not base64 ---
if [ -f "$STIR_SHAKEN_CFG" ]; then
    if grep -Eq 'hdr\(Identity\)\{s\.select,[01],\.\}\{s\.decode\.base64\}' "$STIR_SHAKEN_CFG"; then
        echo "FAIL: stir-shaken.cfg decodes the Identity header with s.decode.base64 -- JWT segments are base64url/unpadded, use s.decode.base64urlt"
        ret=1
    fi
else
    echo "SKIP: stir-shaken.cfg not found at $STIR_SHAKEN_CFG"
fi

if [ $ret -eq 0 ]; then
    echo "PASS: $unitname"
else
    echo "FAIL: $unitname"
fi

exit $ret
