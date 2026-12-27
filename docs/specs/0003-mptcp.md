# 0003 Linux MPTCP transfer

Create native IPPROTO_MPTCP endpoints with a bounded transfer and overall
deadline. Verify the advertised payload and acknowledgement. Sample the
specific socket before and after the timed transfer with iproute2, recording
the kernel's additional subflows separately from the initial path. Fail
closed on missing negotiation or fallback. Verify over Linux loopback and
test sample parsing for missing, fallback and additional paths.
Do not change host path-manager settings or claim physical multipath coverage.
