{% set opentofu = pillar.get('opentofu', {}) %}

# The repo's signing key (packagecloud, F4AF70F66EAC4337EEECC97407D3DFCD4C61499F)
# from https://packages.opentofu.org/opentofu/tofu/gpgkey, dearmored. Upstream
# also lists the key that signs OpenTofu's release artifacts, which apt never
# checks.
opentofu-repo-key:
    file.managed:
        - name: /usr/share/keyrings/opentofu-archive-keyring.gpg
        - source: salt://opentofu/release-key.gpg


opentofu-repo:
    file.managed:
        - name: /etc/apt/sources.list.d/opentofu.list
        # Restrict repo key to only be usable with the opentofu repo
        - contents: deb [signed-by=/usr/share/keyrings/opentofu-archive-keyring.gpg] https://packages.opentofu.org/opentofu/tofu/any/ any main
        - require:
            - file: opentofu-repo-key


# Prevent the repo from upgrading any other packages (ref https://linux.die.net/man/5/apt_preferences)
opentofu-repo-preferences:
    file.managed:
        - name: /etc/apt/preferences.d/opentofu.pref
        - contents: |
            Package: *
            Pin: origin packages.opentofu.org
            Pin-Priority: 1

            Package: tofu
            Pin: origin packages.opentofu.org
            Pin-Priority: 500

    cmd.watch:
        # Update only the relevant repo to keep this fast
        - name: apt-get update -y -o Dir::Etc::sourcelist="sources.list.d/opentofu.list" -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0"
        - watch:
            - file: opentofu-repo
            - file: opentofu-repo-key
            - file: opentofu-repo-preferences


opentofu:
    pkg.installed:
        - name: tofu
        {% if 'version' in opentofu %}
        - version: {{ opentofu.version }}
        {% endif %}
        - require:
            - cmd: opentofu-repo-preferences
