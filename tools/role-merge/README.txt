One-off tooling that produced the unified (role-free) kamailio.cfg and
stir-shaken.cfg from the combined lcr/sbc config (callpipe/combined b613d8ee).

  git show b613d8ee:kamailio/configs/kamailio.cfg > combined.cfg
  python3 decide_kam.py combined.cfg > kamailio.cfg      # then the post-edits below
  git show b613d8ee:kamailio/configs/stir-shaken.cfg > stir.cfg
  python3 decide_stir.py stir.cfg > stir-shaken.cfg

decide_kam.py lists one decision per role region, numbered in #!endif order:
  L = keep the lcr side, S = keep the sbc side, U = keep both, or a function
  that writes the merged block. The rule: code inside NEXTHOP's carrier
  (inbound) branch keeps the sbc side, inside the PBX (outbound) branch the lcr
  side; shared code that differed tests $avp(calltype) / $dlg_var(calltype)
  so inbound behaves as sbc did and outbound as lcr did.

Post-edits made by hand after decide_kam.py (see the commit): the header
comment, WG_TUNNEL_ON, the GWG_CARRIERX / GWG_AMRWB_GW defaults (-1),
the carrier-only gate in ENRICH_DNID_LNP and $dlg_var(calltype) in
SETUP_DIALOG.
