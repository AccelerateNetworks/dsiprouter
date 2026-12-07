SIP regression harness for dSIPRouter/Kamailio configs
=====================================================

Purpose: prove that a config (e.g. the merged LCR+SBC config) behaves like the
configs in production today, by driving the same scripted SIP scenarios through
each config against a copy of that host's routing data, with every external
dependency stubbed, and diffing canonical transcripts of what happened.

Runs on the lab host (sbc3) as root, installed in /root/harness. Nothing in it
talks to the internet or to production; production hosts are only read, once,
by tools/fetch-db.sh (mysqldump --single-transaction, no locks).


Layout
------
  run.sh                     one run of all scenarios against one config + lab DB
  compare.sh                 per-scenario diff of two runs
  labdb.sh                   lab MariaDB instances (build / build-merged / start / stop / sql)
  stopall.sh                 stop a run that is still going and tear everything down
  tools/fetch-db.sh          workstation-side: stream schema+data from a prod host
  lib/netns.sh               the isolated network namespace
  lib/kam.sh                 Kamailio in the namespace + private mount namespace
  lib/pki.sh                 lab-only CA, TLS, STI CA/cert, signing keys
  py/topology.py             listen IPs + every peer (address, dr_gateways, dispatcher, ...)
  py/stubs.py                DNS, HTTPS (LNP, x5u, API), rtpengine ng, HEP stubs
  py/sipua.py                deterministic SIP UA: all carriers/PBXs, UAS and UAC
  py/runner.py               runs scenarios, DB snapshots after each
  py/transcript.py           pcap + logs + DB diffs -> canonical transcripts
  py/discover.py             creates the root-only local env (real DID, PBX, x5u)
  scenarios/scenarios.py     the scenarios
  stubs/bin/exec-stub        stand-in for /usr/local/bin scripts called by exec_avp
  bin/scrub                  masks credentials in text

Root-only, never in the repo:
  /root/harness/local/<db>.env      real numbers/addresses the scenarios need
  /root/harness/out/<label>/        results (pcaps, logs, transcripts)
  /var/lib/sipharness/src/<db>/     dumps from tools/fetch-db.sh
  /var/lib/sipharness/db/<db>/      pristine lab datadirs
  /var/lib/sipharness/pki/          lab keys


One-time setup
--------------
  workstation:  tests/harness/tools/fetch-db.sh lcr lcr root@sbc3.callpipe.com
                tests/harness/tools/fetch-db.sh sbc sbc root@sbc3.callpipe.com
                tar czf - -C tests/harness . | ssh root@sbc3 'tar xzf - -C /root/harness'
  lab host:     /root/harness/labdb.sh build lcr
                /root/harness/labdb.sh build sbc
  Data copied: every table except call records, logs, caches holding call data,
  GUI users and contact tables (denylist in tools/fetch-db.sh; those tables are
  created empty). dsip_lcr_carrier_quality: enabled rows, phone_number/call_id
  blanked. Triggers are created after the data load.
  The DB user/password the config's DBURL expects is created per run from the
  config itself (labdb.sh ensure-user; py/dburl.py never prints it). The DBURL
  must point at localhost (unix socket).


Running
-------
  /root/harness/run.sh <config-dir> <db-name> <label> [--only REGEX] [-M 64 -m 512]
      config-dir: kamailio.cfg (+ stir-shaken.cfg, transnexus.cfg, tls.cfg,
      optional kamailio_local.cfg -> /etc/dsiprouter/kamailio/), used unmodified.
      Takes ~8-10 minutes for all scenarios (failover timeouts dominate).
  /root/harness/compare.sh <labelA> <labelB> [-v] [--only REGEX]

  Baselines:
      run.sh /root/k60test/lcr lcr lcr-a ; run.sh /root/k60test/lcr lcr lcr-b
      run.sh /root/k60test/sbc sbc sbc-a ; run.sh /root/k60test/sbc sbc sbc-b
      compare.sh lcr-a lcr-b ; compare.sh sbc-a sbc-b      (determinism)
  Merged routing DB (third lab DB): lcr's datadir (schema + every table not in
  the merged set) with routing_merge.py's merged.sql applied on top:
      (workstation) cat out/merged.sql | ssh root@sbc3 'cat > /var/lib/sipharness/src/merged/merged.sql'
      labdb.sh build-merged merged lcr /var/lib/sipharness/src/merged/merged.sql
  Unified config: a config dir rendered from the unified-role template plus the
  host's kamailio_local.cfg (#!substdef "!GWG_CARRIERX!<id>!g", #!define
  KAM_CHILDREN 5, ...). run.sh installs kamailio_local.cfg as
  /etc/dsiprouter/kamailio/kamailio_local.cfg inside Kamailio's mount namespace;
  topology/DBURL discovery read it too (a DBURL defined there wins).
      HARNESS_ENV=/root/harness/local/sbc.env run.sh <unified-dir> merged unified-a
      compare.sh lcr-a merged-a --only '^o'               (outbound / LCR role)
      compare.sh sbc-a merged-a --only '^(i|k)'           (inbound / SBC role)
  The scenario numbers must be the same in both runs being compared: use the
  same local env (HARNESS_ENV) for both, or copy local/<db>.env.


Isolation
---------
One network namespace "sipharness" with no link to the host: lo plus a dummy
interface "hk0" holding, as /32s, Kamailio's production listen addresses and
every peer address (carrier and PBX IPs from address/dr_gateways/dispatcher,
synthetic 198.18.0.0/15 addresses for peer hostnames, 198.18.255.1 for the
HTTPS/HEP stub). Traffic between these goes over lo with the production source
IPs, so permissions/address checks, carrier detection and drouting work
unchanged. The default routes point at the dummy device, which discards
everything: any other destination is a black hole. An nftables table inside
the namespace drops output not on lo/hk0 and input not on lo. The host's
nftables (default-deny inbound) is not touched. MariaDB runs with
--skip-networking (socket only). Kamailio runs in a private mount namespace
(lib/kam.sh) where /etc/kamailio, /etc/dsiprouter, /run/mysqld,
/usr/local/bin, /tmp, the STIR/SHAKEN cert cache and the CA bundle are lab
copies; nothing on the host's real paths is changed.


Stubs
-----
  peers      py/sipua.py binds every peer IP (UDP; TCP where the gateway uses
             sip_tcp). Per scenario, carriers/PBXs answer, ring, reject (503,
             486, ...) or stay silent, indexed by attempt number per call.
             OPTIONS/REGISTER/NOTIFY get 200.
  DNS        peer hostnames -> their synthetic IPs; every other name -> the stub
             IP (so LNP, x5u and API hosts all land on the HTTPS stub);
             SRV/NAPTR/AAAA empty, PTR NXDOMAIN.
  HTTPS      LNP dips (any URL with did=): {"lrn": did, "ocn": "", "spid": "",
             "lata": ""} by default, per-DID overrides from /run/sipharness/ctl/lnp.json
             (Ctx.lnp() in scenarios). x5u: the lab STI cert. API: 200.
             Certificates are minted per SNI name from the lab CA, which is in
             the CA bundle/paths Kamailio sees.
  rtpengine  ng protocol on localhost:7722. Logs command + flags; offer/answer
             rewrite c=/m= to the --rtpe-ip and a hashed port; query returns
             tags/medias/streams with each party's advertised endpoint.
  exec_avp   every /usr/local/bin/<script> the config calls is replaced by
             stubs/bin/exec-stub, which logs and replies from
             /run/sipharness/ctl/exec/<script>/<arg|default> (Ctx.exec_reply()).
  HEP        logged (first line + Call-ID).
  STIR/SHAKEN  carriers sign PASSporTs with the lab STI cert (TNAuthList 224C);
             the lab STI root is the only trust anchor in vs_ca_dir.


Transcripts and normalization
-----------------------------
out/<label>/transcripts/<scenario>.txt has: status and checks; SIP grouped per
leg (endpoint pair, in order of first message), every header and SDP line;
rtpengine commands; stub HTTP and exec calls in the scenario's time window;
HEP-traced first lines; DB rows added/changed/removed in every table the
config writes (INSERT/UPDATE/DELETE targets found in the config, plus acc,
missed_calls, cdrs, location; dialog/dialog_vars are excluded - timer-driven
mirrors of memory). Normalized: Via branches, Kamailio-generated tags, RR
did=, ephemeral ports, rtpengine stub ports, Identity (decoded; iat/origid/
signature dropped), Date, DB datetimes/epochs/auto-increment ids, whole-second
durations quoted in quality-flag descriptions ("after only <n>s").
Retransmissions collapse into one message marked "(retransmitted)".
Not compared, for debugging: sip.pcap, kamailio.log (credentials scrubbed),
scenarios/<scenario>.log (Kamailio log lines with the scenario's Call-IDs),
stubs/*.jsonl, exec.log, runner.log.


Scenarios (scenarios/scenarios.py, in run order)
------------------------------------------------
  o01 answer, 21.5 s call, BYE from caller            (outbound, LCR role)
  o02 first carrier 503 -> failover -> answer
  o03 first carrier silent -> timeout failover -> answer
  o04 CANCEL while ringing
  o05 183+200, re-INVITE (hold) from caller, BYE from callee
  o06 trunk full: cap the first carrier's trunk at 1 via RPC, hold a call,
      next call must skip it (htable reloaded after)
  o07 every carrier 503
  o08 4-9 digit number -> 404
  o09 INVITE from an address in no table
  i01 Sinch INVITE with Identity (A) to a real DID -> PBX answers, BYE   (inbound, SBC role)
  i02 Sinch LA (B) -> PBX rings -> CANCEL
  i03 Sinch -> PBX answers, re-INVITE from carrier, BYE from PBX
  i04 BulkVS without Identity
  i05 CarrierX dialing 1NXXNXXXXXX (no +)
  i06 Rule 67: tandem-signed C from Sinch to an unassigned number x3
      (503 Route Advance twice, then the Onvoy-mismatch check)
  i07 caller proven A, then C on the Rule 67 destination -> 503 downgrade reject
  i08 Rule 67 tandem C, live LRN dip (exec stub) says tandem-hosted -> allowed
  i09 tandem C, live LRN dip says IPES -> 503
  i10 BulkVS to an unassigned number, no Identity
  k01 OPTIONS keepalives from carriers, the PBX and an unknown address
Checks encode today's behaviour of the role's config; scenarios of the other
role run too (their results are part of the transcript) but their checks are
expected to fail there.

Adding a scenario: write an async function taking the context S (see Ctx in
py/runner.py: S.uas(role, behaviours), S.call(...), S.ua.invite(...),
S.identity(...), S.lnp(...), S.exec_reply(...), S.rpc(...), S.check(...)),
append it to SCENARIOS. Use 555-01xx placeholders; anything real goes in the
local env file.


Findings the harness surfaced in today's configs
------------------------------------------------
  - LCR config: an outbound INVITE whose From has no display name gets
    From: <null> <sip:...> (uac_replace_from("$fn", ...) with $fn unset);
    Kamailio then cannot parse its own From, rtpengine_answer fails and the
    PBX gets 503 after the carrier answered. The scenarios send a display
    name (as FusionPBX does) so the baselines exercise the normal path.

Known limits
------------
  - TLS peers (sips_tls gateways, e.g. CarrierX outbound on sbc) and
    WebSocket/MS Teams clients are not stubbed.
  - No real RTP: rtpengine is a stub, so media-dependent logic sees clean
    symmetric RTP from the advertised addresses.
  - Timer-driven behaviour (dispatcher pings, DMQ, uac registrations) runs but
    is not part of the transcripts.
