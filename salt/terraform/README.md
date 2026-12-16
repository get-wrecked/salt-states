# Terraform

Installs terraform from the Hashicorp apt repo. `terraform.purged` removes the
package and the repo again. It leaves the HashiCorp keyring in place, because
the vault state's repo uses the same one.
