# Third-Party Notices

Subseek Agent (`github.com/AoiTrace/subseek-agent`) is licensed under the MIT License (see `LICENSE`).

This project links against the following third-party open-source Go modules as **unmodified external dependencies** (no source files are copied, vendored, or modified inside this repository):

## `github.com/iluobei/Xray-core-mmwx`

- **License**: Mozilla Public License Version 2.0 (MPL-2.0)
- **License text**: https://www.mozilla.org/en-US/MPL/2.0/
- **Repository / Source**: https://github.com/iluobei/Xray-core-mmwx
- **Go Module Alias**: Mapped via `replace github.com/xtls/xray-core => github.com/iluobei/Xray-core-mmwx <pseudo-version>` in `go.mod` because the upstream fork retains `module github.com/xtls/xray-core`.
- **Usage**: Linked solely as an external Go module to provide embedded Xray core runtime capabilities (`core.Instance`, extended protocols such as `anytls`, `snell`, `mieru`, `naive`, `hysteria`, `ssh`, `wireguard`, `masque`, and the `proxy.SetVisionLimiterHook` callback).
- **MPL-2.0 Compliance**: Under MPL-2.0 Section 3.3 (Larger Works), combining unmodified MPL-2.0 module code with MIT-licensed files in a single compiled binary permits all original Subseek Agent source files to remain under the MIT License, while the Xray-core-mmwx dependency itself remains governed by MPL-2.0.
