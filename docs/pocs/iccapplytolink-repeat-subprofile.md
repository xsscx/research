# iccApplyToLink repeated subprofile

Input: `/home/xss/research/docs/pocs/iccapplytolink-repeat-subprofile.icc`

One profile completes and writes a link:

```bash
/home/xss/research/iccDEV/Build/Tools/IccApplyToLink/iccApplyToLink /tmp/icc-repro-link-single.icc 0 2 0 crash 0 1 1 1 /home/xss/research/docs/pocs/iccapplytolink-repeat-subprofile.icc 1002
```

Repeating the same profile and selector reaches the null load in `CIccPcsStepScale::Mult` during `CIccCmm::Begin`:

```bash
UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1 /home/xss/research/iccDEV/Build/Tools/IccApplyToLink/iccApplyToLink /tmp/icc-repro-link-repeat.icc 0 2 0 crash 0 1 1 1 /home/xss/research/docs/pocs/iccapplytolink-repeat-subprofile.icc 1002 /home/xss/research/docs/pocs/iccapplytolink-repeat-subprofile.icc 1002
```

The AFL targets are `applytolink-subprofile-single` and `applytolink-subprofile-repeat`. The CFL `icc_link_fuzzer` also exercises the repeated selector shape.
