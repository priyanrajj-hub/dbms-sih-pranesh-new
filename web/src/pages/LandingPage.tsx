import { Link } from 'react-router-dom';
import { ArrowRight, ArrowUpRight } from 'lucide-react';
import { CopyButton } from '../components/CopyButton';

const CLI_SNIPPET = `# Generate validated CycloneDX 1.7 + separate VDR/VEX
sbomforge scan . \\
  --format cyclonedx \\
  --output sbom.cdx.json \\
  --vulns \\
  --fail-on high

# Emit SPDX 2.3 JSON and verify against official schema
sbomforge scan . --format spdx --output sbom.spdx.json
sbomforge validate sbom.cdx.json`;

const ECOSYSTEMS = [
  { name: 'Python', files: 'uv.lock · poetry.lock · Pipfile.lock · pyproject.toml · requirements*.txt', notes: 'Lockfile precedence; AST undeclared import detection' },
  { name: 'JavaScript / TS', files: 'package-lock.json · yarn.lock · pnpm-lock.yaml · package.json', notes: 'Yarn v1 & Berry, pnpm v9, tree-sitter ES/CJS imports' },
  { name: 'Java', files: 'pom.xml · gradle.lockfile · build.gradle(.kts)', notes: 'defusedxml parsing, BOM properties, JAR META-INF' },
  { name: 'Go', files: 'go.mod · go.sum', notes: 'MVS version list from go.mod; go.sum dirhash only' },
  { name: 'Rust', files: 'Cargo.lock · Cargo.toml', notes: 'Full crate checksums and dependency edges' },
  { name: '.NET', files: 'packages.lock.json · *.csproj', notes: 'Direct, transitive, and project references' },
  { name: 'PHP', files: 'composer.lock · composer.json', notes: 'Runtime/dev scopes and dist SHA-1 digests' },
  { name: 'Ruby', files: 'Gemfile.lock', notes: 'GEM, PATH local gems, and CHECKSUMS blocks' },
  { name: 'C / C++', files: 'conan.lock · vcpkg.json', notes: 'Conan v1/v2 refs and vcpkg overrides' },
];

export function LandingPage() {
  return (
    <div className="min-w-0 space-y-14">
      <section className="grid gap-10 border-b border-[var(--border)] pb-12 lg:grid-cols-12 lg:items-start">
        <div className="min-w-0 space-y-6 lg:col-span-7">
          <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-[var(--ink-muted)]">
            SIH1449 · SAH/2023/S-3/0004 / NTRO Smart Automation
          </div>
          <h1 className="max-w-2xl text-3xl font-semibold leading-[1.12] tracking-[-0.025em] sm:text-[44px]">
            Software bills of materials for third-party and in-house code.
          </h1>
          <p className="max-w-xl text-[15px] leading-relaxed text-[var(--ink-secondary)]">
            Custom lockfile and manifest parsers across nine ecosystems, paired with first-party module discovery, vendored file inspection, and AST import detection. Every output validates against official CycloneDX 1.7/1.6 or SPDX 2.3 schemas.
          </p>
          <div className="flex flex-wrap items-center gap-3 pt-1">
            <Link
              to="/scan"
              className="btn-primary inline-flex h-9 items-center gap-2 rounded-[4px] px-4 text-[13px] font-medium"
            >
              Scan a project
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Link>
            <Link
              to="/history"
              className="btn-secondary inline-flex h-9 items-center rounded-[4px] px-4 text-[13px] font-medium"
            >
              History &amp; diff
            </Link>
            <Link
              to="/docs"
              className="inline-flex h-9 items-center gap-1 px-2 text-[13px] font-medium text-[var(--accent)] hover:underline"
            >
              CLI &amp; CI docs
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Link>
          </div>
        </div>

        <div className="min-w-0 lg:col-span-5">
          <div className="min-w-0 overflow-hidden rounded-[6px] border border-[var(--border-strong)] bg-[var(--code-bg)] text-[var(--code-ink)]">
            <div className="flex min-w-0 items-center justify-between gap-2 border-b border-white/10 px-3.5 py-2">
              <span className="truncate font-mono text-[11px] text-white/60">cli — quickstart</span>
              <CopyButton
                text={CLI_SNIPPET}
                label="Copy"
                className="!border-white/15 !bg-white/5 !text-white/80 hover:!border-white/30 hover:!text-white"
              />
            </div>
            <pre className="w-full max-w-full overflow-x-auto p-4 text-[12px] leading-[1.6]">{CLI_SNIPPET}</pre>
          </div>
          <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-3 border-t border-[var(--border)] pt-3 font-mono text-[11px]">
            <div className="min-w-0">
              <div className="text-[var(--ink-muted)]">Formats</div>
              <div className="mt-0.5 text-[var(--ink)]">CDX 1.7/1.6 · SPDX 2.3</div>
            </div>
            <div className="min-w-0">
              <div className="text-[var(--ink-muted)]">Signing &amp; exec</div>
              <div className="mt-0.5 text-[var(--ink)]">Ed25519 · static only</div>
            </div>
            <div className="min-w-0">
              <div className="text-[var(--ink-muted)]">Advisories</div>
              <div className="mt-0.5 text-[var(--ink)]">OSV.dev / VEX</div>
            </div>
            <div className="min-w-0">
              <div className="text-[var(--ink-muted)]">Target &lt;2s</div>
              <div className="mt-0.5 text-[var(--ink)]">925 ms · 206 ms no-SAST</div>
            </div>
          </div>
          <p className="mt-2 font-mono text-[10px] leading-relaxed text-[var(--ink-muted)]">
            Measured: 2,001 deps, warm offline scan + CDX emit (see <code className="text-[var(--ink-secondary)]">docs/BENCHMARK.md</code>).
          </p>
        </div>
      </section>

      <section className="grid gap-8 md:grid-cols-3">
        {[
          {
            idx: '01',
            title: 'In-house & unmanaged discovery',
            desc: 'Tags monorepo services with git commit and SHA-256 digests, inspects vendored banners and JAR META-INF, and flags undeclared Python and JS/TS imports via AST.',
          },
          {
            idx: '02',
            title: 'Private namespace isolation',
            desc: 'Internal namespaces and registries listed in sbomforge.yaml are marked first-party and never transmitted to OSV.dev or any public API.',
          },
          {
            idx: '03',
            title: 'Strict schema & policy gates',
            desc: 'Validates JSON, XML, and tag-value output before returning, audits all 7 NTIA minimum elements without invented values, and exposes exit codes for CI.',
          },
        ].map((item) => (
          <div key={item.idx} className="min-w-0 border-t border-[var(--ink)] pt-4">
            <div className="font-mono text-[11px] text-[var(--ink-muted)]">{item.idx}</div>
            <h2 className="mt-2 text-[15px] font-semibold tracking-tight">{item.title}</h2>
            <p className="mt-2 text-[13px] leading-relaxed text-[var(--ink-secondary)]">{item.desc}</p>
          </div>
        ))}
      </section>

      <section className="min-w-0 space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-[15px] font-semibold tracking-tight">Supported ecosystems</h2>
          <span className="font-mono text-[11px] text-[var(--ink-muted)]">
            9 custom parsers · lockfiles preferred · manifest-only flagged incomplete
          </span>
        </div>
        <div className="panel min-w-0 overflow-x-auto rounded-[6px]">
          <table className="min-w-full divide-y divide-[var(--border)] text-left text-[13px]">
            <thead className="bg-[var(--surface-subtle)] font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
              <tr>
                <th className="px-4 py-2.5 font-medium">Ecosystem</th>
                <th className="px-4 py-2.5 font-medium">Files parsed</th>
                <th className="px-4 py-2.5 font-medium">Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {ECOSYSTEMS.map((eco) => (
                <tr key={eco.name} className="hover:bg-[var(--surface-subtle)]/60">
                  <td className="whitespace-nowrap px-4 py-2.5 font-medium">{eco.name}</td>
                  <td className="px-4 py-2.5 font-mono text-[12px] text-[var(--ink-secondary)]">{eco.files}</td>
                  <td className="px-4 py-2.5 text-[12px] text-[var(--ink-muted)]">{eco.notes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
