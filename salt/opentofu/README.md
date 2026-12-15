# OpenTofu

Installs `tofu` from the OpenTofu apt repo. Pin the version with
`opentofu:version`, a debian package version such as `1.12.6`; on a machine
with the repo configured, `apt-cache madison tofu` lists the available ones.

`opentofu.firewall` lets root reach the repo.
