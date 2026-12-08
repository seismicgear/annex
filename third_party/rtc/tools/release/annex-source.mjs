// annex's ordinary dependency copies are released under its own authority.
// Canonical RTC/WebRTC gitlink releases retain their original admission rules.
import { refuse } from './files.mjs';

export const ANNEX_REPOSITORY = 'seismicgear/annex';
export const ANNEX_SOURCE_VERSION = '0.1.3';
export const ANNEX_DEPENDENCY_LOCKS = Object.freeze([
  'Cargo.lock', 'third_party/rtc/tools/release/package-lock.json',
]);
const providerParts = Object.freeze([
  {
    "path": "third_party/native/openssl/openssl-3.5.10.tar.gz.part-0",
    "bytes": 8000001,
    "sha256": "d0c46a6202070c2dc80f7c7db9e4c0d215454e52214829f04d2ae2a913cbabd2"
  },
  {
    "path": "third_party/native/openssl/openssl-3.5.10.tar.gz.part-1",
    "bytes": 8000001,
    "sha256": "c774d62c646994b77f2fe5cc10a24d6b8cdba8a317ba897588313778bd009b46"
  },
  {
    "path": "third_party/native/openssl/openssl-3.5.10.tar.gz.part-2",
    "bytes": 8000001,
    "sha256": "737064779538389b899b89fa202484b82074ca593e3e8c442a5eda3a958d96fd"
  },
  {
    "path": "third_party/native/openssl/openssl-3.5.10.tar.gz.part-3",
    "bytes": 8000001,
    "sha256": "3989c1106f7f2e0ba659d3bf9d7b0a4ff02ddbf7023b52135fa75108be742f01"
  },
  {
    "path": "third_party/native/openssl/openssl-3.5.10.tar.gz.part-4",
    "bytes": 8000001,
    "sha256": "1e24d9fab0ae684c829e27b6c68cacb83c04860c783cee57bd2871ded6e00284"
  },
  {
    "path": "third_party/native/openssl/openssl-3.5.10.tar.gz.part-5",
    "bytes": 8000001,
    "sha256": "025abe72190cb49590d82ede727a706ca6d9480df942bcb6a62d5b65abfa29b1"
  },
  {
    "path": "third_party/native/openssl/openssl-3.5.10.tar.gz.part-6",
    "bytes": 5337287,
    "sha256": "b303946698e3e13a7ff4445776e0a5e043a5d45f1bc045dec97053379b7ba536"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-0",
    "bytes": 8000001,
    "sha256": "a862874d8054c984cb38ff2f79435d770d85fea17d2cead8f178d06008fcb2b7"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-1",
    "bytes": 8000001,
    "sha256": "c66a3db052382e22dc39e94ba9e5791009d7b2838e66124a8a778650698a1179"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-2",
    "bytes": 8000001,
    "sha256": "42c1711156f778424098bec94a08e9fee5cd20822ee989aaaa5fedbac2cc788e"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-3",
    "bytes": 8000001,
    "sha256": "93100563cffb90b2df033c134928144589d6bff729872b3196d93d567211b3f3"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-4",
    "bytes": 8000001,
    "sha256": "1a84f0d2d9f6079cedafa9f93e4bb02a31ccda65fe7b0adb7b6e3be538572b48"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-5",
    "bytes": 8000001,
    "sha256": "db92b0ddbac11869f8c159cb6c80f32ab748132dfcf9987d0fa4cabd85301989"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-6",
    "bytes": 8000001,
    "sha256": "43b83744e3401d1f2c55e168c207980ec6500a347202247f7bd231f485ae1521"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-7",
    "bytes": 8000001,
    "sha256": "e1b9fa7bd9b79fc544fc9184d6a5d4971a8eb7b9726cf8abee542006b650302a"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-8",
    "bytes": 8000001,
    "sha256": "a8a31866cd4d79b9160365948cc88b8a31ce0a659cd46c0a9c5e562c536beea1"
  },
  {
    "path": "third_party/rtc/rtc-dtls/vendor/boringssl-source/source.tar.gz.part-9",
    "bytes": 3433445,
    "sha256": "c7e79da3a9a29ff4fab883d5550ead52318f3d324eec8d55471085b6719fa647"
  }
]);
const requiredFiles = Object.freeze([
  'Cargo.toml', 'Cargo.lock', 'LICENSE.md', '.cargo/config.toml', 'rust-toolchain.toml',
  'scripts/native-build-environment.mjs',
  'third_party/rtc/rtc/Cargo.toml', 'third_party/rtc/rtc/build.rs',
  'third_party/rtc/rtc-dtls/Cargo.toml', 'third_party/rtc/rtc-dtls/build.rs',
  'third_party/rtc/rtc-dtls/owned_provider.rs', 'third_party/rtc/rtc-dtls/native/CMakeLists.txt',
  'third_party/webrtc/Cargo.toml', 'third_party/webrtc/build.rs',
  'third_party/rtc/tools/release/annex-source.mjs',
  'third_party/rtc/tools/release/build_gate.rs',
  'third_party/rtc/tools/release/verifier_source_gate.rs',
  'scripts/prepare-runtime-crypto.mjs', 'scripts/vendor/forge-prepare-runtime-crypto.mjs',
]);

export function validateAnnexSource(manifest, names) {
  if (manifest.source.repository !== ANNEX_REPOSITORY || manifest.packageVersion !== ANNEX_SOURCE_VERSION ||
      manifest.gitlinks.length || manifest.files.some(file => file.gitBlob === null) ||
      requiredFiles.some(name => !names.has(name)) ||
      ANNEX_DEPENDENCY_LOCKS.some(name => !manifest.dependencyLocks.includes(name)))
    refuse('ANNEX_SOURCE_CLOSURE');
  const files = new Map(manifest.files.map(file => [file.path, file]));
  // These are the immutable upstream archive bytes, including both provider
  // components. annex overlays are separately bound by the signed full tree.
  for (const part of providerParts) {
    const file = files.get(part.path);
    if (!file || file.sha256 !== part.sha256 || file.byteLength !== part.bytes || file.mode !== 0o600)
      refuse('ANNEX_SOURCE_PROVIDER_PIN');
  }
}
