#!/bin/bash
# end-to-end check of kamPatchedModule from kamailio/debian/13.sh in a clean Debian 13 container:
# fresh host, run again, kamailio loading the patched modules, package reinstall, removal, a
# diversion made by hand, the older --package form, a source the patch no longer fits, a missing
# packaged copy, uninstall. Needs network (apt, the kamailio source). From the repo root:
#   mkdir /tmp/t && cp kamailio/debian/13.sh kamailio/*.patch tests/installer/debian13_patched_modules.sh /tmp/t/
#   docker run --rm -v /tmp/t:/t:ro debian:trixie bash /t/debian13_patched_modules.sh
export DEBIAN_FRONTEND=noninteractive
FAILS=0
ok()   { echo "  ok   $*"; }
bad()  { echo "  FAIL $*"; FAILS=$((FAILS+1)); }
chk()  { local d="$1"; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
printerr()  { echo "  [err] $*"; }
printwarn() { echo "  [warn] $*"; }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
ndiv() { dpkg-divert --list | grep -c "kamailio/modules/$1.so "; }

echo "== packages"
apt-get update -qq >/dev/null
apt-get install -y -qq kamailio kamailio-extra-modules build-essential git patch pkg-config \
    libevent-dev libcurl4-openssl-dev libssl-dev bison flex ca-certificates >/dev/null 2>&1 || { echo "apt failed"; exit 2; }
dpkg-query -W kamailio kamailio-extra-modules
KAM_SRC_VER=$(dpkg-query -W -f '${Version}' kamailio | sed -E 's/^[0-9]+://; s/-[^-]*$//')
SRC_DIR=/usr/local/src
KAM_MODULES_DIR=$(find /usr/lib{32,64,}/{i386*/*,i386*/kamailio/*,x86_64*/*,x86_64*/kamailio/*,*} -name drouting.so -printf '%h' -quit 2>/dev/null)
echo "version $KAM_SRC_VER modules $KAM_MODULES_DIR"
git clone -q --depth 1 -c advice.detachedHead=false -b ${KAM_SRC_VER} https://github.com/kamailio/kamailio.git ${SRC_DIR}/kamailio || exit 2
# the helper exactly as the installer has it
sed -n '/^function kamPatchedModule() {/,/^}/p' /t/13.sh > /tmp/helper.sh
. /tmp/helper.sh
D=$KAM_MODULES_DIR/dialog.so; H=$KAM_MODULES_DIR/http_async_client.so
PD=$(sha $D); PH=$(sha $H)
DP=/t/dialog-bye-all.patch; HP=/t/http-async-stale-event.patch
both() { kamPatchedModule dialog $DP require >/tmp/mk.log 2>&1 && kamPatchedModule http_async_client $HP if-applies >>/tmp/mk.log 2>&1; }
state() { # ours installed, packaged kept at .distrib, exactly one local diversion each
    chk "$1: dialog.so is our build"            test "$(sha $D)" = "$(sha $SRC_DIR/kamailio/src/modules/dialog/dialog.so)"
    chk "$1: http_async_client.so is our build" test "$(sha $H)" = "$(sha $SRC_DIR/kamailio/src/modules/http_async_client/http_async_client.so)"
    chk "$1: packaged dialog kept"              test "$(sha $D.distrib)" = "$PD"
    chk "$1: packaged http_async_client kept"   test "$(sha $H.distrib)" = "$PH"
    chk "$1: one diversion each"                test "$(ndiv dialog)$(ndiv http_async_client)" = "11"
    chk "$1: both local"                        test "$(dpkg-divert --listpackage $D)$(dpkg-divert --listpackage $H)" = "LOCALLOCAL"
}
clean() {
    chk "$1: no diversions"            test "$(dpkg-divert --list | grep -c kamailio/modules)" = "0"
    chk "$1: packaged dialog back"     test "$(sha $D)" = "$PD"
    chk "$1: packaged http_async back" test "$(sha $H)" = "$PH"
    chk "$1: no stray files"           test -z "$(ls $KAM_MODULES_DIR | grep -E '\.(distrib|debian)$')"
}

echo "== A fresh host"
both; chk "A: helper succeeded" test $? = 0 || tail -5 /tmp/mk.log
state A
chk "A: our builds differ from the packaged" test "$(sha $D)" != "$PD" -a "$(sha $H)" != "$PH"
dpkg-divert --list | grep kamailio

echo "== B run again"
both; chk "B: helper succeeded" test $? = 0
state B

echo "== C kamailio loads the patched modules"
cat > /tmp/k.cfg <<CFG
listen=udp:127.0.0.1:5099
mpath="$KAM_MODULES_DIR/"
loadmodule "tm.so"
loadmodule "sl.so"
loadmodule "rr.so"
loadmodule "pv.so"
loadmodule "textops.so"
loadmodule "ctl.so"
modparam("ctl", "binrpc", "unix:/tmp/kctl")
loadmodule "dialog.so"
loadmodule "http_async_client.so"
request_route { dlg_manage(); if (is_method("OPTIONS")) { dlg_bye("all"); } sl_send_reply("200", "ok"); }
CFG
kamailio -c -f /tmp/k.cfg >/tmp/kc.log 2>&1; rc=$?; chk "C: kamailio -c" test $rc = 0; [ $rc = 0 ] || tail -6 /tmp/kc.log
kamailio -DD -E -m 64 -M 8 -f /tmp/k.cfg >/tmp/kr.log 2>&1 &
KP=$!; sleep 4
kamcmd -s unix:/tmp/kctl dlg.stats_active >/tmp/rpc.log 2>&1; rc=$?
chk "C: kamailio runs and the dialog module answers RPC" test $rc = 0; cat /tmp/rpc.log | tr -d "\n\t"; echo
chk "C: modules listed as loaded" test "$(kamcmd -s unix:/tmp/kctl core.modules | grep -c -E '^(dialog|http_async_client)$')" = "2"
chk "C: still running" kill -0 $KP
kill $KP; wait $KP 2>/dev/null
chk "C: no errors while running" test "$(grep -c -E 'ERROR|CRITICAL' /tmp/kr.log)" = "0"; grep -E 'ERROR|CRITICAL' /tmp/kr.log | head -5

echo "== D package reinstall, then run again"
apt-get install --reinstall -y -qq kamailio kamailio-extra-modules >/dev/null 2>&1; chk "D: reinstall" test $? = 0
state "D after reinstall"
both; chk "D: helper succeeded" test $? = 0
state "D after re-run"

echo "== E removal, then a diversion made by hand as on the routers"
kamPatchedModule dialog $DP remove && kamPatchedModule http_async_client $HP remove; chk "E: remove" test $? = 0
clean "E removed"
kamPatchedModule dialog "" remove && kamPatchedModule http_async_client "" remove; chk "E: remove again is harmless" test $? = 0
for m in dialog http_async_client; do
    dpkg-divert --local --rename --divert $KAM_MODULES_DIR/$m.so.distrib --add $KAM_MODULES_DIR/$m.so >/dev/null
    install -m 644 $SRC_DIR/kamailio/src/modules/$m/$m.so $KAM_MODULES_DIR/$m.so
done
both; chk "E: helper on a hand-made diversion" test $? = 0
state "E hand-made"

echo "== F diversion in the form the previous installer commit used (--package, .debian)"
kamPatchedModule dialog $DP remove; kamPatchedModule http_async_client $HP remove
dpkg-divert --package dsiprouter --rename --divert $D.debian --add $D >/dev/null
install -m 644 $SRC_DIR/kamailio/src/modules/dialog/dialog.so $D
kamPatchedModule dialog $DP require >/tmp/mk.log 2>&1; chk "F: helper accepts it" test $? = 0
chk "F: still one diversion, packaged kept" test "$(ndiv dialog)" = "1" -a "$(sha $D.debian)" = "$PD"
kamPatchedModule dialog $DP remove; chk "F: remove" test $? = 0
clean "F removed"

echo "== G source no longer takes the http_async_client patch (upstream changed it)"
both
git -C $SRC_DIR/kamailio checkout -q -- src/modules/http_async_client
sed -i 's/LM_DBG("cleaning up cell %p\\n", cell);/LM_DBG("cleaning up the cell %p\\n", cell);/' $SRC_DIR/kamailio/src/modules/http_async_client/http_multi.c
git -C $SRC_DIR/kamailio -c user.email=t@t -c user.name=t commit -q -m "upstream moved" -- src/modules/http_async_client
kamPatchedModule http_async_client $HP if-applies >/tmp/g.log 2>&1; chk "G: helper succeeded" test $? = 0
cat /tmp/g.log | head -3
chk "G: packaged http_async_client back, diversion gone" test "$(sha $H)" = "$PH" -a "$(ndiv http_async_client)" = "0" -a ! -e $H.distrib
chk "G: dialog untouched" test "$(ndiv dialog)" = "1" -a "$(sha $D.distrib)" = "$PD"

echo "== H a required patch that does not apply fails and changes nothing"
before=$(sha $H)
kamPatchedModule http_async_client $HP require >/tmp/h.log 2>&1; chk "H: fails" test $? != 0
cat /tmp/h.log | head -2
chk "H: nothing changed" test "$(sha $H)" = "$before" -a "$(ndiv http_async_client)" = "0"

echo "== I diversion registered but the packaged copy is missing"
mv $D.distrib /tmp/dialog.keep
before=$(sha $D)
kamPatchedModule dialog $DP require >/tmp/i.log 2>&1; chk "I: fails" test $? != 0
tail -1 /tmp/i.log
chk "I: for the right reason" grep -q "which is missing" /tmp/i.log
chk "I: module in place untouched" test "$(sha $D)" = "$before"
kamPatchedModule dialog "" remove; chk "I: remove keeps the only module file" test -e $D -a "$(ndiv dialog)" = "0"
apt-get install --reinstall -y -qq kamailio >/dev/null 2>&1
chk "I: reinstall restores the packaged module" test "$(sha $D)" = "$PD"

echo "== J uninstall order: diversions removed, then purge"
git -C $SRC_DIR/kamailio reset -q --hard HEAD~1
both; state "J reinstalled"
kamPatchedModule dialog "" remove; kamPatchedModule http_async_client "" remove
clean "J before purge"
apt-get -y -qq remove --purge 'kamailio*' >/dev/null 2>&1; chk "J: purge" test $? = 0
chk "J: nothing left behind" test "$(dpkg-divert --list | grep -c kamailio)" = "0" -a -z "$(ls $KAM_MODULES_DIR 2>/dev/null)"

echo "== result: $FAILS failed"
exit $FAILS
