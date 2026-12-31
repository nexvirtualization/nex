// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { bundleTestModule } from "./test-helpers.mjs";

const { guestLogoID, guestLogoSrc } = await import(bundleTestModule(new URL("./guest-os.ts", import.meta.url), "guest-os", true));

for (const [id, file] of [
  ["aerynos", "aerynos.svg"],
  ["almalinux", "almalinux.svg"],
  ["alpine", "alpine.svg"],
  ["amzn", "amazon-linux.svg"],
  ["anduinos", "anduinos.svg"],
  ["antix", "antix.png"],
  ["arch", "arch.png"],
  ["artix", "artix.png"],
  ["aurora", "aurora.svg"],
  ["bazzite", "bazzite-256.png"],
  ["biglinux", "biglinux.png"],
  ["bluefin", "bluefin.svg"],
  ["bluestar", "bluestar.png"],
  ["cachyos", "cachyos.png"],
  ["centos", "centos.svg"],
  ["debian", "debian.svg"],
  ["deepin", "deepin.ico"],
  ["devuan", "devuan.ico"],
  ["elementary", "elementary.svg"],
  ["endeavouros", "endeavouros.png"],
  ["fedora", "fedora.ico"],
  ["freebsd", "freebsd-favicon.ico"],
  ["fydeos", "fydeos.png"],
  ["garuda", "garuda.svg"],
  ["gentoo", "gentoo.svg"],
  ["kali", "kali.svg"],
  ["kde-linux", "kde-linux.png"],
  ["kdelinux", "kde-linux.png"],
  ["linux", "linux.svg"],
  ["linux_lite", "linuxlite.png"],
  ["linuxlite", "linuxlite.png"],
  ["linuxmint", "linuxmint.svg"],
  ["mageia", "mageia-favicon.png"],
  ["manjaro", "manjaro.svg"],
  ["minios", "minios.svg"],
  ["mswindows", "windows.svg"],
  ["mx", "mx-linux-logo.png"],
  ["neon", "kde-neon.svg"],
  ["netbsd", "netbsd-favicon.ico"],
  ["nixos", "nixos.svg"],
  ["nobara", "nobara.svg"],
  ["ol", "oracle-linux.png"],
  ["omarchy", "omarchy.svg"],
  ["openbsd", "openbsd-favicon.ico"],
  ["openmandriva", "openmandriva.png"],
  ["opensuse", "opensuse.ico"],
  ["opensuse-leap", "opensuse-leap.svg"],
  ["opensuse-tumbleweed", "opensuse-tumbleweed.svg"],
  ["parrot", "parrot.svg"],
  ["pikaos", "pikaos.svg"],
  ["pop", "pop.svg"],
  ["puppy", "puppy.png"],
  ["q4os", "q4os.png"],
  ["rhel", "rhel.svg"],
  ["rocky", "rocky.svg"],
  ["serpentos", "aerynos.svg"],
  ["slackware", "slackware.ico"],
  ["sled", "suse-sle.svg"],
  ["sles", "suse-sle.svg"],
  ["solus", "solus-symbol.svg"],
  ["sparky", "sparky.png"],
  ["steamos", "steamos.ico"],
  ["tails", "tails-symbol.png"],
  ["tuxedo", "tuxedo.svg"],
  ["ubuntu", "ubuntu.svg"],
  ["void", "void.svg"],
  ["windows", "windows.svg"],
  ["zimaos", "zimaos.svg"],
  ["zorin", "zorin.svg"],
]) {
  assert.ok(existsSync(new URL(`../public/guest-os/${file}`, import.meta.url)));
  const logoID = guestLogoID({ guest: { os_id: id, os: `${id} guest` } });
  assert.equal(logoID, id);
  assert.equal(guestLogoSrc(logoID), `/guest-os/${file}`);
}

for (const id of [undefined, "unknown", "__proto__", "../../private", "https://example.invalid/icon.svg"]) {
  const logoID = guestLogoID({ guest: { os_id: id, os: "Guest-reported OS" } });
  assert.equal(guestLogoSrc(logoID), undefined);
}

assert.equal(guestLogoSrc(guestLogoID({ spec: { guest_os: "linux" } })), "/guest-os/linux.svg");
assert.equal(guestLogoSrc(guestLogoID({ spec: { guest_os: "windows" } })), "/guest-os/windows.svg");
assert.equal(guestLogoSrc(guestLogoID({ guest: { os: "FreeBSD" }, spec: { guest_os: "linux" } })), undefined);
assert.equal(guestLogoID({}), "");
assert.equal(guestLogoSrc(guestLogoID({ guest: { os_id: "Deepin", os: "deepin" } })), "/guest-os/deepin.ico");

const saved = { os: "Debian GNU/Linux 13", os_id: "debian", observed_at: "2026-09-25T01:02:03Z" };
for (const state of ["running", "pmsuspended", "shut off", "unknown"]) {
  assert.equal(guestLogoSrc(guestLogoID({ state, detected_os: saved, spec: { guest_os: "linux" } })), "/guest-os/debian.svg");
}
// A reinstall replaces the old icon; never borrow the old ID.
assert.equal(guestLogoSrc(guestLogoID({ guest: { os: "FreeBSD" }, detected_os: saved })), undefined);
assert.equal(guestLogoSrc(guestLogoID({ detected_os: { ...saved, os: "<script>", os_id: "../../private" } })), undefined);

console.log("guest OS icons: local assets, canonical IDs and safe fallback passed");
