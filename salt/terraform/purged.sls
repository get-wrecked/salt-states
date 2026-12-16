# Removes what terraform/init.sls installed, for hosts that have moved to
# OpenTofu (see opentofu/). The HashiCorp keyring stays: the vault state
# verifies its repo against the same file.
terraform:
    pkg.purged


terraform-repo:
    file.absent:
        - name: /etc/apt/sources.list.d/hashicorp-terraform.list
        - require:
            - pkg: terraform


terraform-repo-preferences:
    file.absent:
        - name: /etc/apt/preferences.d/hashicorp-terraform.pref
        - require:
            - pkg: terraform
