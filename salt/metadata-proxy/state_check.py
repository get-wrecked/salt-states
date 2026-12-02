#!/usr/bin/env python3
"""Apply the metadata-proxy state for real and check who gets which identity.

Runs as root inside the repo's Docker image with NET_ADMIN; ./test-state next
to this file builds the image and starts it. The users and identities are the
ones in pillar/test.sls.

The firewall rules are applied to the container's own network namespace, with
the output policy the saltmasters use. Google is faked: the metadata server
runs in a network namespace of its own, reached over a veth pair, with a
server on ports 80 and 443, and the proxy is pointed at a fake IAM Credentials
API. The container has no systemd, so the proxy is started by hand from what
the unit file says.

The metadata server is kept off the container's own addresses because a
local address is always routed over lo. On a VM the metadata traffic leaves
on the VM's network interface, and filter OUTPUT keeps seeing that interface
even for a connection the nat table redirects to lo, so a rule that leans on
lo would pass here and fail there.
"""

import configparser
import datetime
import json
import pwd
import shlex
import subprocess
import sys
import textwrap
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATES = "iptables,iptables.cloud_metadata,metadata-proxy"
PILLAR = {"iptables": {"apply": True, "output_policy": "DROP"}}
CONFIG_PATH = "/etc/metadata-proxy.json"
UNIT_PATH = "/etc/systemd/system/metadata-proxy.service"
PROXY_LOG = "/tmp/metadata-proxy.log"

METADATA_ADDRESS = "169.254.169.254"
METADATA = "http://%s" % METADATA_ADDRESS
IAM_PORT = 8080
EMAIL_PATH = "/computeMetadata/v1/instance/service-accounts/default/email"
TOKEN_PATH = "/computeMetadata/v1/instance/service-accounts/default/token"

VM_EMAIL = "saltmaster@example-test.iam.gserviceaccount.com"
VM_TOKEN = "fake-vm-token"
PROJECT_NUMBER = "123456789"

# From pillar/test.sls
MAPPED_USER = "terraform"
MAPPED_EMAIL = "terraform@example-test.iam.gserviceaccount.com"
DEFAULT_COMPUTE_USER = "_apt"
DEFAULT_COMPUTE_EMAIL = "%s-compute@developer.gserviceaccount.com" % PROJECT_NUMBER
UNMAPPED_USER = "nobody"

REFUSED = {"error": "ConnectionRefusedError"}

# What a mapped user's process does to find out who it is
CLIENT = textwrap.dedent("""
    import json, sys, urllib.error, urllib.request

    request = urllib.request.Request(sys.argv[1], headers={"Metadata-Flavor": "Google"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            result = {"status": response.status, "body": response.read().decode()}
    except urllib.error.HTTPError as error:
        result = {"status": error.code, "body": error.read().decode()}
    except urllib.error.URLError as error:
        result = {"error": type(error.reason).__name__}
    print(json.dumps(result))
    """)


def main():
    subprocess.run(["useradd", "--system", MAPPED_USER], check=True)
    metadata_server = start_fake_google()

    # Without this the blocked checks below would pass on a host where the
    # fake server was unreachable to begin with
    before = fetch(UNMAPPED_USER, METADATA + EMAIL_PATH)
    if before != ok(VM_EMAIL):
        sys.exit("the fake metadata server does not work: %r" % (before,))

    apply_states()
    with open(CONFIG_PATH) as fh:
        listeners = json.load(fh)["listeners"]
    ports = {listener["user"]: listener["port"] for listener in listeners}
    proxy = start_proxy()

    failures = run_checks(ports)

    proxy.terminate()
    metadata_server.terminate()
    if failures:
        print_diagnostics()
        sys.exit("%d checks failed" % failures)
    print("all checks passed")


def start_fake_google():
    """Serve the IAM Credentials API here, and start the metadata server in a
    network namespace of its own, behind a veth pair."""
    server = ThreadingHTTPServer(("127.0.0.1", IAM_PORT), FakeGoogle)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    # unshare execs the server, so its pid is the namespace's
    metadata_server = subprocess.Popen(
        ["unshare", "--net", sys.executable, __file__, "serve-metadata"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    namespace = ["nsenter", "--target", str(metadata_server.pid), "--net"]
    for command in (
        ["ip", "link", "add", "meta0", "type", "veth", "peer", "name", "meta1"]
        + ["netns", str(metadata_server.pid)],
        ["ip", "addr", "add", "169.254.169.1/24", "dev", "meta0"],
        ["ip", "link", "set", "meta0", "up"],
        namespace + ["ip", "addr", "add", "%s/24" % METADATA_ADDRESS, "dev", "meta1"],
        namespace + ["ip", "link", "set", "meta1", "up"],
    ):
        subprocess.run(command, check=True)

    # The server binds once its address exists, then says so
    metadata_server.stdin.close()
    if metadata_server.stdout.readline() != "ready\n":
        sys.exit("the fake metadata server did not start")
    return metadata_server


def serve_metadata():
    """The fake metadata server, run by start_fake_google in its namespace."""
    sys.stdin.read()
    servers = [
        ThreadingHTTPServer((METADATA_ADDRESS, port), FakeGoogle) for port in (80, 443)
    ]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


class FakeGoogle(BaseHTTPRequestHandler):
    """The real metadata server, with the VM's own identity, and the IAM
    Credentials API, which names the service account in the token it mints."""

    def do_GET(self):
        values = {
            EMAIL_PATH: VM_EMAIL,
            TOKEN_PATH: json.dumps(
                {"access_token": VM_TOKEN, "expires_in": 3599, "token_type": "Bearer"}
            ),
            "/computeMetadata/v1/project/numeric-project-id": PROJECT_NUMBER,
        }
        if self.path in values:
            self.respond(200, values[self.path])
        else:
            self.respond(404, "not found")

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        prefix = "/projects/-/serviceAccounts/"
        suffix = ":generateAccessToken"
        if self.headers["Authorization"] != "Bearer %s" % VM_TOKEN:
            self.respond(403, "not the VM's token")
        elif self.path.startswith(prefix) and self.path.endswith(suffix):
            email = urllib.parse.unquote(self.path[len(prefix) : -len(suffix)])
            expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
                hours=1
            )
            self.respond(
                200,
                json.dumps(
                    {
                        "accessToken": minted_token(email),
                        "expireTime": expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ),
            )
        else:
            self.respond(404, "not found")

    def respond(self, status, body):
        body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def minted_token(email):
    return "fake-token-for-%s" % email


def fetch(user, url):
    """Request the url as the given local user. Returns the status and body,
    or the name of the error that kept the connection from being made."""
    account = pwd.getpwnam(user)
    output = subprocess.run(
        [sys.executable, "-c", CLIENT, url],
        user=account.pw_uid,
        group=account.pw_gid,
        extra_groups=[],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    return json.loads(output)


def ok(body):
    return {"status": 200, "body": body}


def apply_states():
    """Apply the states, firewall included. Starting a service cannot work
    without systemd, so those failures are expected; anything else is not."""
    output = subprocess.run(
        [
            "salt-call",
            "--out",
            "json",
            "state.sls",
            STATES,
            "pillar=%s" % json.dumps(PILLAR),
        ],
        stdout=subprocess.PIPE,
    ).stdout
    states = json.loads(output)["local"]
    if not isinstance(states, dict):
        sys.exit("the states did not compile: %r" % (states,))
    failed = [
        "%s: %s" % (key, state["comment"])
        for key, state in sorted(states.items())
        if state["result"] is False and not needs_systemd(key, state)
    ]
    if failed:
        sys.exit("states failed:\n%s" % "\n".join(failed))


def needs_systemd(key, state):
    return key.startswith("service_|-") or state["name"] == "systemctl daemon-reload"


def start_proxy():
    """Start the proxy as its unit would: same user, command and capabilities,
    but with the fake IAM Credentials API."""
    unit = configparser.RawConfigParser(strict=False)
    unit.optionxform = str
    unit.read(UNIT_PATH)
    service = unit["Service"]
    capabilities = ",".join(
        "+" + capability[len("CAP_") :].lower()
        for capability in service["AmbientCapabilities"].split()
    )
    command = [
        "setpriv",
        "--reuid=%s" % service["User"],
        "--regid=%s" % service["Group"],
        "--init-groups",
        "--inh-caps=%s" % capabilities,
        "--ambient-caps=%s" % capabilities,
        *shlex.split(service["ExecStart"]),
        "--iam-credentials=http://127.0.0.1:%d" % IAM_PORT,
    ]
    proxy = subprocess.Popen(command, stderr=open(PROXY_LOG, "w"))
    # Only the mapped user may connect to its port, so that is who waits for it
    deadline = time.monotonic() + 10
    while fetch(MAPPED_USER, METADATA + EMAIL_PATH) == REFUSED:
        if proxy.poll() is not None or time.monotonic() > deadline:
            print_diagnostics()
            sys.exit("the proxy did not start")
        time.sleep(0.2)
    return proxy


def run_checks(ports):
    mapped_port = "http://127.0.0.1:%d" % ports[MAPPED_USER]
    default_compute_port = "http://127.0.0.1:%d" % ports[DEFAULT_COMPUTE_USER]
    checks = [
        (
            "mapped user is its service account",
            MAPPED_USER,
            METADATA + EMAIL_PATH,
            ok(MAPPED_EMAIL),
        ),
        (
            "mapped user gets a token for its service account",
            MAPPED_USER,
            METADATA + TOKEN_PATH,
            minted_token(MAPPED_EMAIL),
        ),
        (
            "default compute user is the default compute service account",
            DEFAULT_COMPUTE_USER,
            METADATA + EMAIL_PATH,
            ok(DEFAULT_COMPUTE_EMAIL),
        ),
        (
            "default compute user gets a token for that account",
            DEFAULT_COMPUTE_USER,
            METADATA + TOKEN_PATH,
            minted_token(DEFAULT_COMPUTE_EMAIL),
        ),
        (
            "root still reaches the real server",
            "root",
            METADATA + EMAIL_PATH,
            ok(VM_EMAIL),
        ),
        (
            "root still reaches the real server on 443",
            "root",
            "%s:443%s" % (METADATA, EMAIL_PATH),
            ok(VM_EMAIL),
        ),
        ("unmapped user is refused", UNMAPPED_USER, METADATA + EMAIL_PATH, REFUSED),
        (
            "unmapped user is refused on 443",
            UNMAPPED_USER,
            "%s:443%s" % (METADATA, EMAIL_PATH),
            REFUSED,
        ),
        (
            "mapped user is refused on 443, which is not redirected",
            MAPPED_USER,
            "%s:443%s" % (METADATA, EMAIL_PATH),
            REFUSED,
        ),
        (
            "unmapped user cannot connect to an identity port",
            UNMAPPED_USER,
            mapped_port + EMAIL_PATH,
            REFUSED,
        ),
        (
            "mapped user cannot connect to another user's identity port",
            DEFAULT_COMPUTE_USER,
            mapped_port + EMAIL_PATH,
            REFUSED,
        ),
        (
            "nor the other way around",
            MAPPED_USER,
            default_compute_port + EMAIL_PATH,
            REFUSED,
        ),
        (
            "root cannot connect to an identity port",
            "root",
            mapped_port + EMAIL_PATH,
            REFUSED,
        ),
    ]
    failures = 0
    for description, user, url, expected in checks:
        actual = fetch(user, url)
        if url.endswith(TOKEN_PATH):
            actual = access_token(actual)
        if actual == expected:
            print("ok    %s" % description)
        else:
            failures += 1
            print("FAIL  %s: %s as %s" % (description, url, user))
            print("      expected %r" % (expected,))
            print("      got      %r" % (actual,))
    return failures


def access_token(result):
    """The token out of a token response, or the result as it is if it is not one."""
    try:
        return json.loads(result["body"])["access_token"]
    except (KeyError, ValueError):
        return result


def print_diagnostics():
    for command in (["iptables-save"], ["cat", PROXY_LOG]):
        print("\n$ %s" % " ".join(command), flush=True)
        subprocess.run(command)


if __name__ == "__main__":
    if sys.argv[1:] == ["serve-metadata"]:
        serve_metadata()
    else:
        main()
