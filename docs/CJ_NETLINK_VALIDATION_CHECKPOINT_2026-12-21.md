# Validation checkpoint — 2026-12-21

This documentation-only checkpoint requests the existing push-triggered validation workflows for the pending validation branch. No application source, workflow, or test code is changed by this commit.

- Last validated stable: `c5449caf3261a41cbdb46e2d40d7b75f8bce931a`.
- Pending source/test revision: `d0ffbad43a5d28aa1c3f3047cd7e416092ce4f15`.
- Required gates: Netlink E2E, all cross-platform CI jobs, and unsigned iPhone Candidate for the integrated revision. A successful native Linux reference test is not a substitute for any gate.
- Promotion remains withheld pending successful gates and review of route-filter compatibility and test robustness. The existing unsigned candidate is not a physical-device test result.
