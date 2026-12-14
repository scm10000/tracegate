# Third-Party Notices and Release File Classification

**Private R46 candidate derived from R44; includes a Windows test portability correction. Not approved for publication.**

Node.js 18+ and Windows PowerShell/cmd.exe are externally supplied. Native reproduction requires separately authorized QNX SDP 8.0, the QNX target with tracelogger, traceprinter and OpenSSL, and an externally supplied QEMU test environment. No third-party packages, QNX tooling or firmware, private raw trace, keys, or VM images are bundled. This notice grants no license.

## Exact first-party candidate scope: 39 paths

This list is generated from the unchanged R44 manifest. Its optional derived audit artifacts are a separate class and are not part of these 39. Classifications do not authorize public release; respect the manifest denylist and review content.

- `README-R39.md`
- `R40-COUNTERARGUMENT-EVAL-AND-LIVE-DEMO-SOP.md`
- `R41-QNX-POSIX-WIN-REPRO-AND-REVIEW.md`
- `R42-FIRST-TIME-JUDGE-PATH-AND-REVIEW.md`
- `R43-COMPLETION-EXPERIMENT-DESIGN.md`
- `UNCUT-R44-DEMO-RUNBOOK.md`
- `VISIBLE-DEMO-SCREEN-GUIDE.md`
- `REPRODUCIBILITY-TWO-TRACKS.md`
- `THIRD-PARTY-NOTICES.md`
- `PUBLIC-RELEASE-MANIFEST.json`
- `native-gate.mjs`
- `r39-ephemeral-display-card.mjs`
- `r39-host-verify-wrapper.mjs`
- `r39-live-run-continuity-verifier.mjs`
- `r39-preflight-and-repro.mjs`
- `r42-first-time-judge-overview.mjs`
- `r43-completion-latency-candidate.mjs`
- `r44-measurement-verdict-demo.mjs`
- `run-windows-demo.ps1`
- `run-windows-demo.cmd`
- `qnx-target-repro/tracegate-workload.c`
- `qnx-target-repro/v9-qnx-capture.sh`
- `qnx-target-repro/v9-qnx-single-camera-run.sh`
- `qnx-target-repro/capture-export.sh`
- `qnx-target-repro/compare.mjs`
- `qnx-target-repro/print-guest-screen-badge.sh`
- `qnx-target-repro/r43-completion-candidate/tracegate-workload-r43-candidate.c`
- `qnx-target-repro/r43-completion-candidate/v9-qnx-r43-candidate-capture.sh`
- `qnx-target-repro/r43-completion-candidate/v9-qnx-r44-single-camera-run.sh`
- `tests/r33-isolated-clock-precision.test.mjs`
- `tests/r34-full-payload-and-win-cli.test.mjs`
- `tests/r36-receipt-compare-and-upperbits.test.mjs`
- `tests/r37-preflight-repro-and-badges.test.mjs`
- `tests/r39-visible-ephemeral-and-separation.test.mjs`
- `tests/r40-runid-session-consistency.test.mjs`
- `tests/r41-qnx-posix-shell-and-cross-os-repro.test.mjs`
- `tests/r42-first-time-judge-screen.test.mjs`
- `tests/r43-completion-latency-candidate.test.mjs`
- `tests/r44-measurement-verdict-and-units.test.mjs`

## Evidence and approval boundaries

Bundled synthetic reports are synthetic only; fresh continuous private QNX 8/QEMU and Windows demo footage and raw captures are not bundled. Verified normal virtual guest operation is not physical hardware proof, abnormal/stress matrix validation, or an official score. The locked 50 ms dispatch-start verdict and the 80 ms experimental completion display are distinct.

No root OSI LICENSE is included. Confirm author authority and obtain explicit owner approval before adding a license, publishing a repository or video, or submitting.

## Portable test coverage

R44-NEW-T05 always exercises the Windows/Node no-overwrite CLI and checks the exact QNX-only shell guard and its ordering before capture writes. On vanilla Windows without POSIX sh, it reports that the actual shell subprocess did not run. On a non-QNX POSIX host with sh, it also must execute the exact launcher and observe exit 2 and the QNX-only refusal text. This does not change the QNX launcher or either timing threshold.
