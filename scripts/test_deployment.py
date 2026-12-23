"""Run only in a disposable local Compose project. No GPU or feed collection."""
import json
import os
import secrets
import subprocess
import sys
import tempfile
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MOUNTS = {
    "db": set(), "provision": {"migration_verifier", "api_verifier", "runtime_verifier"},
    "migrate": {"migration_db"}, "worker": {"runtime_db"},
    "api": {"api_db", "bearer"}, "dashboard": {"bearer"},
}
PROCESS = """
import os, pathlib
status = pathlib.Path('/proc/self/status').read_text().splitlines()
fields = dict(line.split(':', 1) for line in status if ':' in line)
assert os.getuid() and int(fields['CapEff'],16)==0 and int(fields['NoNewPrivs'])==1
assert not pathlib.Path('/app/.env').exists()
assert set(os.listdir('/run/secrets')) == EXPECTED
"""
SEED = """
from tempfile import TemporaryFile
from threatcortex.db.connection import database_engine
from threatcortex.db.service import collect_persisted
from threatcortex.ingestion.parse import parse_feed
with TemporaryFile(dir=".cache") as probe:
    probe.write(b"synthetic")
engine = database_engine()
with engine.connect() as c:
    assert c.exec_driver_sql('select current_user').scalar() == 'tc_runtime'
feed = b'<rss><channel><item><title>Synthetic</title><link>https://example.org/test</link></item></channel></rss>'
collect_persisted(engine, 'sans', lambda: parse_feed(feed, 'sans'))
"""
READ = """
from threatcortex.api.main import reader_engine
with reader_engine().connect() as c:
    assert c.exec_driver_sql('select current_user').scalar() == 'tc_api'
    assert not c.exec_driver_sql("select has_table_privilege('intelligence_items','INSERT')").scalar()
"""
CLIENT = """
from http.client import HTTPConnection
from threatcortex.dashboard.client import get
conn = HTTPConnection('api',8000,timeout=4)
conn.request('GET','/api/v1/statistics')
assert conn.getresponse().status == 401
assert get('statistics').intelligence == 1
"""


def exercise(stack, project):
    stack("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "100")
    networks = {}
    for service, expected in MOUNTS.items():
        cid = stack("ps", "-a", "-q", service).strip()
        info, = json.loads(subprocess.check_output(["docker", "inspect", cid]))
        host = info["HostConfig"]
        assert host["ReadonlyRootfs"] and not host["Privileged"]
        assert host["CapDrop"] == ["ALL"] and "no-new-privileges:true" in host["SecurityOpt"]
        assert min(host[k] for k in ("PidsLimit", "Memory", "NanoCpus")) > 0
        assert info["Config"]["User"].split(":")[0] not in ("", "0", "root")
        mounts = {m["Destination"]: m["RW"] for m in info["Mounts"]}
        assert "/var/run/docker.sock" not in mounts
        assert {p: w for p, w in mounts.items() if p.startswith("/run/secrets/")} == {
            "/run/secrets/" + key: False for key in expected}
        assert bool(host["PortBindings"]) == (service == "dashboard")
        networks[service] = set(info["NetworkSettings"]["Networks"])
        if service in ("provision", "migrate"):
            assert info["State"]["Status"] == "exited" and info["State"]["ExitCode"] == 0
        else:
            assert info["State"]["Health"]["Status"] == "healthy"
        if service in ("worker", "api", "dashboard"):
            stack("exec", "-T", service, "python", "-c", f"EXPECTED={expected!r}\n" + PROCESS)
    assert networks["dashboard"].isdisjoint(networks["db"] | networks["worker"])
    assert networks["worker"].isdisjoint(networks["api"])
    for network in networks["worker"] | networks["api"] | networks["db"]:
        assert network.startswith(project + "_")
        result, = json.loads(subprocess.check_output(["docker", "network", "inspect", network]))
        assert result["Internal"]
    stack("exec", "-T", "db", "sh", "-ec",
          'test ! -e /usr/local/bin/gosu && test ! -e /usr/bin/perl && postgres -V | grep -q "PostgreSQL) 17[.]"')
    stack("exec", "-T", "db", "sh", "-ec",
          'test "$(id -u)" = 70 && busybox | head -1 | grep -q "v1.38.0"')

    def sql(query):
        return stack("exec", "-T", "db", "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
                     "-U", "postgres", "-d", "threatcortex", "-c", query).strip()

    assert sql("SHOW data_checksums") == "on"
    assert sql("SELECT datlocprovider FROM pg_database WHERE datname=current_database()") == "b"
    assert sql("SELECT count(*) FROM pg_roles WHERE rolname IN ('tc_runtime','tc_migration','tc_api')"
               " AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)") == "3"
    assert sql("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid="
               "'intelligence.intelligence_items'::regclass") == "tc_migration"
    stack("exec", "-T", "worker", "python", "-c", SEED)
    stack("exec", "-T", "api", "python", "-c", READ)
    stack("exec", "-T", "dashboard", "python", "-c", CLIENT)
    ip, port = stack("port", "dashboard", "8501").strip().split(":")
    assert ip == "127.0.0.1" and int(port)
    conn = HTTPConnection(ip, int(port), timeout=5)
    conn.request("GET", "/_stcore/health")
    assert conn.getresponse().status == 200
    conn.close()
    stack("stop", "worker", "dashboard", "api")
    with tempfile.TemporaryFile() as archive:
        stack("exec", "-T", "db", "pg_dump", "-Fc", "-U", "postgres", "threatcortex",
              stdout=archive)
        # Prove restore brings back data in this disposable project.
        sql("TRUNCATE intelligence.intelligence_items CASCADE")
        assert sql("SELECT count(*) FROM intelligence.intelligence_items") == "0"
        archive.seek(0)
        stack("exec", "-T", "db", "pg_restore", "-U", "postgres", "-d", "threatcortex",
              "--clean", "--if-exists", "--exit-on-error", "--single-transaction", stdin=archive)
    stack("down")
    stack("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "100")
    stack("exec", "-T", "dashboard", "python", "-c", CLIENT)


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    project = "tc_full_" + secrets.token_hex(12)
    with tempfile.TemporaryDirectory() as directory:
        path = str(Path(directory) / "credentials")
        subprocess.run([sys.executable, "scripts/init_stack.py", path], cwd=ROOT, check=True)
        env = dict(os.environ, TC_PROJECT=project, TC_SECRET_DIR=path, TC_MODE="test", TC_PORT="0")

        def stack(*args, stdin=None, stdout=subprocess.PIPE):
            return subprocess.run(["deploy/full/stack", *args], cwd=ROOT, env=env, check=True,
                                  stdin=stdin, stdout=stdout, text=True).stdout

        config = json.loads(stack("config", "--format", "json"))
        assert config["name"] == project and config["networks"]["collection"]["internal"]
        assert set(config["services"]) == set(MOUNTS)
        stack("build", "db", "migrate")
        try:
            scan_status = 0
            if "--scan" in sys.argv:
                scan_status = subprocess.call([sys.executable, "ci/security.py", "images", project])
            exercise(stack, project)
        finally:
            stack("down", "--volumes")
            subprocess.run(["docker", "image", "rm", project + "-app:locked", project + "-db:locked"], check=True)
    print("Deployment checks passed")
    if scan_status:
        raise SystemExit(scan_status)


if __name__ == "__main__":
    main()
