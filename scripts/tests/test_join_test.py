"""The join test's checks, on configs, certificates, $DATA trees, disks and
records made here."""
import base64
import hashlib
import pathlib
import struct
import sys
import tempfile
import unittest
import uuid

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import join_test as jt  # noqa: E402

SECRET = bytes(range(32))
ROOTS = {name: bytes([i]) * 32 for i, name in enumerate(jt.ROOT_TAGS, 1)}


def record(tag: int, content: bytes) -> bytes:
    return tag.to_bytes(2, "big") + len(content).to_bytes(2, "big") + content


def config(roots: dict[str, bytes] = ROOTS, token_secret: bytes = SECRET, people: bytes | None = None) -> bytes:
    """A join config as join.md lays it out (its records need not satisfy
    the join's rules: the test reads only the layout and tags)."""
    body = (record(1, b"\x11" * 16) + record(2, token_secret) + record(3, b"127.0.0.1:7443")
            + record(4, b"issuer.join-test.example")
            + b"".join(record(jt.ROOT_TAGS[n], roots[n]) for n in ("issuer", "cluster", "internal", "raft", "storage"))
            + (record(jt.PEOPLE_ROOT, people) if people else b"")
            + record(jt.CREDENTIALS_ROOT, roots["credentials"]))
    head = jt.MAGIC + (1).to_bytes(2, "big") + (0).to_bytes(2, "big") + len(body).to_bytes(4, "big") + body
    out = head + hashlib.sha256(head).digest()
    return out + bytes(jt.PARTITION - len(out))


def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    if n < 0x100:
        return bytes([tag, 0x81, n]) + content
    return bytes([tag, 0x82]) + n.to_bytes(2, "big") + content


def certificate(spki_der: bytes, version: bool = True) -> bytes:
    """A certificate's shape around `spki_der`; the signature is not one."""
    name = tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, b"\x55\x04\x03") + tlv(0x0C, b"root"))))
    alg = tlv(0x30, tlv(0x06, b"\x2a\x86\x48\xce\x3d\x04\x03\x02"))
    validity = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"360101000000Z"))
    tbs = tlv(0x30, (tlv(0xA0, tlv(0x02, b"\x02")) if version else b"") + tlv(0x02, b"\x01") + alg + name
              + validity + name + spki_der + tlv(0xA3, tlv(0x30, b"")))
    return tlv(0x30, tbs + alg + tlv(0x03, b"\x00" + b"\x30" * 70))


def spki_for(n: int) -> bytes:
    """A P-256 SubjectPublicKeyInfo's shape, its point made from `n`."""
    alg = tlv(0x30, tlv(0x06, b"\x2a\x86\x48\xce\x3d\x02\x01") + tlv(0x06, b"\x2a\x86\x48\xce\x3d\x03\x01\x07"))
    return tlv(0x30, alg + tlv(0x03, b"\x00\x04" + bytes([n]) * 64))


def pem(der: bytes) -> str:
    text = base64.b64encode(der).decode()
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64)) \
        + "\n-----END CERTIFICATE-----\n"


class Config(unittest.TestCase):
    def test_pins_and_secret_read_from_the_layout(self):
        c = config()
        self.assertEqual(jt.pins(c), ROOTS)
        self.assertEqual(jt.secret(c), SECRET)
        self.assertIsNone(jt.people_pin(c))
        self.assertEqual(jt.people_pin(config(people=b"\x0a" * 32)), b"\x0a" * 32)

    def test_a_damaged_config_does_not_read(self):
        good = config()
        n = int.from_bytes(good[12:16], "big")
        for at in (0, 9, 11, 20, 16 + n + 1, jt.PARTITION - 1):
            bad = bytearray(good)
            bad[at] ^= 1
            with self.assertRaises(ValueError, msg=at):
                jt.config_records(bytes(bad))
        with self.assertRaises(ValueError):
            jt.config_records(good[:-1])


class Certificates(unittest.TestCase):
    def test_spki_is_found_with_and_without_a_version(self):
        key = spki_for(3)
        self.assertEqual(jt.spki(certificate(key)), key)
        self.assertEqual(jt.spki(certificate(key, version=False)), key)

    def test_pem_holds_each_certificate(self):
        a, b = certificate(spki_for(1)), certificate(spki_for(2))
        self.assertEqual(jt.pem_certificates(pem(a)), [a])
        self.assertEqual(jt.pem_certificates(pem(a) + pem(b)), [a, b])
        self.assertEqual(jt.pem_certificates("nothing"), [])


class Outputs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = pathlib.Path(self.tmp.name)
        keys = {name: spki_for(i) for i, name in enumerate(jt.ROOT_TAGS, 1)}
        self.config = config({n: hashlib.sha256(k).digest() for n, k in keys.items()})
        (self.data / "join").mkdir()
        (self.data / "join" / "role").write_text("storage\n")
        (self.data / "join" / "env").write_text("FELIXD_NODE_ID=storage-1\nFELIX_BROKERS=storage-1:7000\n"
                                                "FELIX_CLIENT_ADVERTISE_ADDR=192.0.2.21:7000\nFELIX_NODE_ADVERTISE_ADDR=192.0.2.21:5001\n")
        for kind in jt.ROLE_KINDS["storage"]:
            service, stem = jt.KIND_FILES[kind]
            (self.data / "credentials" / service).mkdir(parents=True, exist_ok=True)
            for ext in ("pem", "key"):
                (self.data / "credentials" / service / f"{stem}.{ext}").write_text("x")
        (self.data / jt.LEASE_KEYS_FILE).write_text(base64.b64encode(bytes(range(32))).decode() + "\n")
        (self.data / "trust").mkdir()
        for name, key in keys.items():
            (self.data / "trust" / f"{name}.pem").write_text(pem(certificate(key)))
        self.cluster_key = keys["cluster"]
        (self.data / "trust" / "client-ca.pem").write_text(pem(certificate(keys["cluster"])))
        self.keys = keys

    def tearDown(self):
        self.tmp.cleanup()

    def errors(self) -> list[str]:
        return jt.output_errors(self.data, self.config, "storage", "storage-1")

    def test_a_finished_storage_join_passes(self):
        self.assertEqual(self.errors(), [])

    def with_people(self) -> bytes:
        """The config pins a People root and the bundle holds it."""
        people = spki_for(9)
        self.config = config({n: hashlib.sha256(k).digest() for n, k in self.keys.items()},
                             people=hashlib.sha256(people).digest())
        (self.data / "trust" / "client-ca.pem").write_text(pem(certificate(self.cluster_key)) + pem(certificate(people)))
        return people

    def test_the_client_ca_bundle_is_the_cluster_root_then_the_people_root(self):
        self.with_people()
        self.assertEqual(self.errors(), [])

    def test_an_older_issuer_s_bundle_is_the_cluster_root_alone(self):
        # No People pin: the bundle must hold the cluster root and nothing else.
        self.assertEqual(self.errors(), [])
        (self.data / "trust" / "client-ca.pem").write_text(pem(certificate(self.cluster_key))
                                                           + pem(certificate(spki_for(9))))
        self.assertEqual(self.errors(), ["trust/client-ca.pem is not the cluster root the config pinned"])

    def test_a_bundle_out_of_order_or_missing_fails(self):
        people = self.with_people()
        bundle = self.data / "trust" / "client-ca.pem"
        bundle.write_text(pem(certificate(people)) + pem(certificate(self.cluster_key)))
        self.assertEqual(self.errors(), ["trust/client-ca.pem is not the cluster root then the People root the config pinned"])
        bundle.write_text(pem(certificate(self.cluster_key)))
        self.assertEqual(self.errors(), ["trust/client-ca.pem is not the cluster root then the People root the config pinned"])
        bundle.unlink()
        self.assertEqual(self.errors(), ["no trust/client-ca.pem"])

    def test_the_people_root_in_any_other_trust_file_fails(self):
        people = self.with_people()
        cluster = self.data / "trust" / "cluster.pem"
        cluster.write_text(cluster.read_text() + pem(certificate(people)))
        self.assertIn("the People root is in trust/cluster.pem", self.errors())

    def test_no_role_is_an_unfinished_join(self):
        (self.data / "join" / "role").unlink()
        self.assertIn("no join/role", self.errors()[0])

    def test_another_role_or_node_fails(self):
        self.assertTrue(jt.output_errors(self.data, self.config, "worker", "storage-1"))
        self.assertTrue(jt.output_errors(self.data, self.config, "storage", "storage-2"))

    def test_a_broker_with_no_address_fails(self):
        env = self.data / "join" / "env"
        env.write_text(env.read_text().replace("192.0.2.21:5001", "192.0.2.22:5001"))
        self.assertIn("does not say where the machine's broker is", self.errors()[0])

    def test_pending_or_failed_state_left_behind_fails(self):
        (self.data / "join" / "pending").mkdir()
        self.assertEqual(self.errors(), ["join/pending is still there"])

    def test_a_missing_credential_fails(self):
        (self.data / "credentials" / "broker" / "cp-client.key").unlink()
        self.assertEqual(self.errors(), ["no credentials/broker/cp-client.key"])

    def test_a_credential_the_role_does_not_hold_fails(self):
        (self.data / "credentials" / "control-plane").mkdir()
        (self.data / "credentials" / "control-plane" / "api.pem").write_text("x")
        self.assertEqual(len(self.errors()), 1)

    def test_a_root_that_is_not_the_pinned_one_fails(self):
        (self.data / "trust" / "raft.pem").write_text(pem(certificate(spki_for(9))))
        self.assertEqual(self.errors(), ["trust/raft.pem is not the root the config pinned"])
        (self.data / "trust" / "raft.pem").unlink()
        self.assertEqual(self.errors(), ["no trust/raft.pem"])

    def test_the_secret_is_found_raw_or_in_hex(self):
        (self.data / "clean").write_text("nothing")
        self.assertEqual(jt.secret_errors(SECRET, [self.data]), [])
        for form in (SECRET, SECRET.hex().encode(), SECRET.hex().upper().encode()):
            leak = self.data / "join" / "leak"
            leak.write_bytes(b"before " + form + b" after")
            self.assertEqual(len(jt.secret_errors(SECRET, [self.data])), 1)
            self.assertEqual(len(jt.secret_errors(SECRET, [leak])), 1)
            leak.unlink()


class Issuer(unittest.TestCase):
    def test_one_issued_join_passes(self):
        log = "nl-issuer: serving on 127.0.0.1:7443\nnl-issuer: 127.0.0.1: Join(Issued)\n"
        self.assertEqual(jt.issued_errors(log), [])
        self.assertTrue(jt.issued_errors(log + "nl-issuer: 127.0.0.1: Join(Issued)\n"))
        self.assertTrue(jt.issued_errors("nl-issuer: 127.0.0.1: Join(Refused(UnknownToken))\n"))


def gpt_disk(path: pathlib.Path, parts: list[tuple[str, int, int]]) -> None:
    """A disk with a GPT whose entries are (name, first LBA, sectors)."""
    sectors = 4096 + 34
    with path.open("wb") as f:
        f.truncate(sectors * 512)
        f.seek(512)
        hdr = bytearray(92)
        hdr[:8] = b"EFI PART"
        struct.pack_into("<QII", hdr, 72, 2, 128, 128)
        f.write(hdr)
        for i, (name, first, n) in enumerate(parts):
            e = bytearray(128)
            e[:16] = uuid.uuid4().bytes_le
            e[16:32] = uuid.uuid4().bytes_le
            struct.pack_into("<QQ", e, 32, first, first + n - 1)
            e[56:56 + 2 * len(name)] = name.encode("utf-16-le")
            f.seek(2 * 512 + i * 128)
            f.write(e)


class Disk(unittest.TestCase):
    def test_the_config_lands_on_the_config_partition_only(self):
        with tempfile.TemporaryDirectory() as d:
            disk = pathlib.Path(d) / "disk.raw"
            gpt_disk(disk, [("ninelives-data", 34, 2048), ("ninelives-config", 2082, 2048)])
            c = config()
            jt.write_config(disk, c)
            raw = disk.read_bytes()
            self.assertEqual(raw[2082 * 512:2082 * 512 + jt.PARTITION], c)
            self.assertFalse(any(raw[34 * 512:2082 * 512]))

    def test_no_single_1_mib_config_partition_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            disk = pathlib.Path(d) / "disk.raw"
            for parts in ([("ninelives-data", 34, 2048)],
                          [("ninelives-config", 34, 2047)],
                          [("ninelives-config", 34, 2048), ("ninelives-config", 2082, 2048)]):
                gpt_disk(disk, parts)
                with self.assertRaises(ValueError):
                    jt.write_config(disk, config())
            gpt_disk(disk, [("ninelives-config", 34, 2048)])
            with self.assertRaises(ValueError):
                jt.write_config(disk, config()[:-1])


class Records(unittest.TestCase):
    def rec(self, state: str, **kw) -> dict:
        return {"service": "join", "state": state, **kw}

    def test_an_exit_0_after_waits_passes(self):
        recs = [self.rec("running"), self.rec("exited", code=75), self.rec("backoff"),
                self.rec("running"), self.rec("exited", code=0)]
        self.assertEqual(jt.join_errors(recs), [])

    def test_anything_else_fails(self):
        self.assertTrue(jt.join_errors([]))
        self.assertTrue(jt.join_errors([self.rec("exited", code=78), self.rec("failed")]))
        self.assertTrue(jt.join_errors([self.rec("exited", code=78), self.rec("exited", code=0)]))
        self.assertTrue(jt.join_errors([self.rec("exited", code=75)]))
        self.assertTrue(jt.join_errors([self.rec("exited", signal=9)]))


class Launch(unittest.TestCase):
    def test_fd3_is_the_device_and_the_command_is_unchanged(self):
        cmd = jt.with_fd3("/dev/loop7", "/bin/nl-join", "--data", "/d")
        self.assertEqual(cmd[:2], ["sh", "-c"])
        self.assertIn('3<>"$dev"', cmd[2])
        self.assertEqual(cmd[3:], ["sh", "/dev/loop7", "/bin/nl-join", "--data", "/d"])


class StaysOutOfImages(unittest.TestCase):
    """The test ceremony makes roots that would let anyone issue a
    cluster's certificates: none of its code may reach an image."""

    REPO = SCRIPTS.parent

    def test_it_is_built_only_with_its_feature(self):
        import tomllib
        cargo = tomllib.loads((self.REPO / "issuer" / "Cargo.toml").read_text())
        self.assertIs(cargo["package"]["autobins"], False)
        bins = {b["name"]: b for b in cargo["bin"]}
        self.assertEqual(bins["nl-test-ceremony"]["required-features"], ["test-ceremony"])
        self.assertNotIn("required-features", bins["nl-issuer"])
        self.assertNotIn("default", cargo["features"])
        lib = (self.REPO / "issuer" / "src" / "lib.rs").read_text()
        self.assertIn('#[cfg(feature = "test-ceremony")]\npub mod ceremony;', lib)

    def test_the_image_build_asks_for_nl_issuer_and_nl_people_alone_with_no_features(self):
        build = (self.REPO / "scripts" / "init-build.sh").read_text()
        line = next(l for l in build.splitlines() if "crate=issuer" in l)
        self.assertIn("bin_args=(--bin nl-issuer --bin nl-people)", line)
        self.assertNotIn("nl-test-ceremony", line)
        self.assertNotIn("features", line)
        self.assertNotIn("test-ceremony", build)
        for listing in self.REPO.glob("images/**/*.toml"):
            self.assertNotIn("test-ceremony", listing.read_text(), listing)


class LeaseKeysAndAttestedOutputs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = pathlib.Path(self.tmp.name)
        keys = {name: spki_for(i) for i, name in enumerate(jt.ROOT_TAGS, 1)}
        self.config = config({n: hashlib.sha256(k).digest() for n, k in keys.items()})
        (self.data / "join").mkdir()
        (self.data / "join" / "role").write_text("core\n")
        (self.data / "join" / "env").write_text(
            "FELIXD_NODE_ID=core-1\nNINELIVES_ATTESTED=1\n"
        )
        for kind in jt.ROLE_KINDS["core"]:
            service, stem = jt.KIND_FILES[kind]
            (self.data / "credentials" / service).mkdir(parents=True, exist_ok=True)
            for ext in ("pem", "key"):
                (self.data / "credentials" / service / f"{stem}.{ext}").write_text("x")
        (self.data / jt.LEASE_KEYS_FILE).write_text(
            base64.b64encode(bytes(range(32))).decode() + "\n"
        )
        (self.data / "trust").mkdir()
        for name, key in keys.items():
            (self.data / "trust" / f"{name}.pem").write_text(pem(certificate(key)))
        (self.data / "trust" / "client-ca.pem").write_text(pem(certificate(keys["cluster"])))
        (self.data / "tpm").mkdir()
        (self.data / jt.TPM_CLUSTER_KEY).write_bytes(b"wrapped-cluster-key")

    def tearDown(self):
        self.tmp.cleanup()

    def test_lease_keys_validation(self):
        self.assertEqual(jt.lease_keys_errors(self.data, "core"), [])
        self.assertEqual(jt.lease_keys_errors(self.data, "storage"), [])
        # Worker must NOT carry lease-keys.
        self.assertTrue(jt.lease_keys_errors(self.data, "worker"))
        f = self.data / jt.LEASE_KEYS_FILE
        # Up to 4 distinct 32-byte keys pass.
        four = "\n".join(base64.b64encode(bytes([i]) * 32).decode() for i in range(1, 5)) + "\n"
        f.write_text(four)
        self.assertEqual(jt.lease_keys_errors(self.data, "core"), [])
        # 5 keys fails.
        five = "\n".join(base64.b64encode(bytes([i]) * 32).decode() for i in range(1, 6)) + "\n"
        f.write_text(five)
        self.assertTrue(jt.lease_keys_errors(self.data, "core"))
        # Duplicate seed fails.
        dup = base64.b64encode(b"\xaa" * 32).decode()
        f.write_text(f"{dup}\n{dup}\n")
        self.assertIn("duplicate", jt.lease_keys_errors(self.data, "core")[0])
        # Wrong length fails.
        f.write_text(base64.b64encode(b"\xaa" * 16).decode() + "\n")
        self.assertIn("16 bytes", jt.lease_keys_errors(self.data, "core")[0])
        # Invalid base64 fails.
        f.write_text("not!base64!\n")
        self.assertIn("invalid base64", jt.lease_keys_errors(self.data, "core")[0])
        # Empty fails.
        f.write_text("")
        self.assertIn("0 keys", jt.lease_keys_errors(self.data, "core")[0])
        # Missing fails for broker roles, passes for worker.
        f.unlink()
        self.assertEqual(jt.lease_keys_errors(self.data, "core"), [f"no {jt.LEASE_KEYS_FILE}"])
        self.assertEqual(jt.lease_keys_errors(self.data, "worker"), [])

    def test_attested_outputs_require_attested_env_and_cluster_key(self):
        self.assertEqual(jt.attested_output_errors(self.data, self.config, "core", "core-1"), [])
        (self.data / "join" / "env").write_text("FELIXD_NODE_ID=core-1\nNINELIVES_ATTESTED=0\n")
        self.assertIn("NINELIVES_ATTESTED=1",
                      jt.attested_output_errors(self.data, self.config, "core", "core-1")[0])
        (self.data / "join" / "env").write_text("FELIXD_NODE_ID=core-1\nNINELIVES_ATTESTED=1\n")
        (self.data / jt.TPM_CLUSTER_KEY).unlink()
        self.assertEqual(jt.attested_output_errors(self.data, self.config, "core", "core-1"),
                         [f"no {jt.TPM_CLUSTER_KEY}"])


class VtpmAndEkCa(unittest.TestCase):
    REPO = SCRIPTS.parent

    def test_qemu_vtpm_args_by_architecture(self):
        sock = pathlib.Path("/tmp/swtpm-sock")
        self.assertEqual(
            jt.qemu_vtpm_args(sock, "x86_64"),
            ["-chardev", "socket,id=chrtpm,path=/tmp/swtpm-sock",
             "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
             "-device", "tpm-crb,tpmdev=tpm0"],
        )
        self.assertEqual(
            jt.qemu_vtpm_args(sock, "aarch64")[-1],
            "tpm-tis-device,tpmdev=tpm0",
        )
        with self.assertRaises(ValueError):
            jt.qemu_vtpm_args(sock, "riscv64")

    def test_swtpm_and_serve_commands(self):
        state = pathlib.Path("/tmp/tpm")
        sock = pathlib.Path("/tmp/tpm.sock")
        conf = pathlib.Path("/tmp/swtpm_setup.conf")
        setup = jt.swtpm_setup_command(state, conf)
        self.assertEqual(setup[:4], ["swtpm_setup", "--tpm2", "--tpmstate", "/tmp/tpm"])
        self.assertIn("--create-ek-cert", setup)
        self.assertEqual(setup[-2:], ["--config", "/tmp/swtpm_setup.conf"])
        cmd = jt.swtpm_command(state, sock, log_file=pathlib.Path("/tmp/swtpm.log"))
        self.assertEqual(cmd[:2], ["swtpm", "socket"])
        self.assertIn("--tpm2", cmd)
        self.assertIn("type=unixio,path=/tmp/tpm.sock", cmd)
        self.assertIn("file=/tmp/swtpm.log", cmd)
        tcp = jt.swtpm_tcp_command(state, 2321)
        self.assertIn("type=tcp,port=2321", tcp)
        self.assertIn("type=tcp,port=2322", tcp)
        serve = jt.serve_command(pathlib.Path("/bin/nl-issuer"), pathlib.Path("/data"))
        self.assertNotIn("--ek-ca", serve)
        serve_ek = jt.serve_command(pathlib.Path("/bin/nl-issuer"), pathlib.Path("/data"),
                                    ek_ca=pathlib.Path("/ek/ca.pem"))
        self.assertEqual(serve_ek[-2:], ["--ek-ca", "/ek/ca.pem"])

    def test_ci_ek_ca_config_and_openssl_generation(self):
        with tempfile.TemporaryDirectory() as d:
            ca_dir = pathlib.Path(d) / "ek-ca"
            cert, key = jt.generate_ci_ek_ca(ca_dir)
            self.assertTrue(cert.is_file())
            self.assertTrue(key.is_file())
            certs = jt.pem_certificates(cert.read_text())
            self.assertEqual(len(certs), 1)
            self.assertTrue(jt.spki(certs[0]))
            setup_conf, localca_conf = jt.write_ci_ek_ca_config(ca_dir, cert, key)
            self.assertIn(str(localca_conf), setup_conf.read_text())
            self.assertIn(str(cert), localca_conf.read_text())
            self.assertIn(str(key), localca_conf.read_text())

    def test_boot_sh_syntax_and_vtpm_requires_swtpm(self):
        import os
        import subprocess
        boot = self.REPO / "tools" / "boot.sh"
        syntax = subprocess.run(["bash", "-n", str(boot)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        with tempfile.TemporaryDirectory() as d:
            fake_bin = pathlib.Path(d) / "bin"
            fake_bin.mkdir()
            # Provide a minimal docker stub on PATH without swtpm.
            docker = fake_bin / "docker"
            docker.write_text("#!/bin/sh\nexit 0\n")
            docker.chmod(0o755)
            for tool in ("bash", "mkdir", "dirname", "basename", "sed", "chmod"):
                real = subprocess.run(["which", tool], capture_output=True, text=True).stdout.strip()
                if real:
                    (fake_bin / tool).symlink_to(real)
            img = pathlib.Path(d) / "img.raw"
            img.write_bytes(b"")
            out = pathlib.Path(d) / "out"
            env = {**os.environ, "PATH": str(fake_bin)}
            res = subprocess.run(
                ["/bin/bash", str(boot), "--image", str(img), "--out", str(out), "--vtpm"],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("--vtpm needs swtpm", res.stderr)


if __name__ == "__main__":
    unittest.main()
