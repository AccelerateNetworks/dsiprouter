#!/usr/bin/env python3
"""decide_stir.py <stir-shaken.cfg> > merged : unified-role decisions for stir-shaken.cfg."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from merge_roles import parse, resolve
src = open(sys.argv[1]).read().split('\n')
regs = parse(src)
assert len(regs) == 9, len(regs)
# 1-2 inbound attest decode: sbc (base64url + 5.7+ jansson_get_field order); 3 OCN capture;
# 4 skip carrier-sourced; 5 strip customer Identity; 6-7 signing: lcr (pre-LCR dest,
# rotated x5u token); 8 sign log; 9 TN spam tiers
D = {1: 'S', 2: 'S', 3: 'U', 4: 'U', 5: 'U', 6: 'L', 7: 'L', 8: 'U', 9: 'U'}
print('\n'.join(resolve(src, {regs[n - 1][0]: d for n, d in D.items()}, regs=regs)), end='')
