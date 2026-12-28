import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, FileCode2, GitBranch, Lock, ShieldCheck, Zap } from 'lucide-react';

const ECOSYSTEMS = [
  { name: 'Python', files: 'uv.lock, poetry.lock, Pipfile.lock, pyproject.toml, requirements*.txt' },
  { name: 'JavaScript / TS', files: 'package-lock.json, yarn.lock (v1 & Berry), pnpm-lock.yaml, package.json' },
  { name: 'Java', files: 'pom.xml, gradle.lockfile, build.gradle(.kts)' },
  { name: 'Go', files: 'go.mod (MVS selection) + go.sum (dirhash only)' },
  { name: 'Rust', files: 'Cargo.lock, Cargo.toml' },
  { name: '.NET', files: 'packages.lock.json, *.csproj' },
  { name: 'PHP', files: 'composer.lock, composer.json' },
  { name: 'Ruby', files: 'Gemfile.lock' },
  { name: 'C / C++', files: 'conan.lock, vcpkg.json' },
];

export function LandingPage() {
  return (
    <div className="space-y-12">
      <section className="rounded-2xl border border-slate-200 bg-white px-6 py-12 shadow-sm sm:px-10 dark:border-slate-800 dark:bg-slate-900">
        <div className="max-w-3xl space-y-5">
          <div className="inline-flex items-center gap-2 rounded-full border border-sky-200 bg-sky-50 px-3 py-1 text-xs font-medium text-sky-800 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-300">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            SIH1449 · NTRO Smart Automation
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-slate-900 sm:text-5xl dark:text-white">
            Complete SBOMs for open-source and in-house software.
          </h1>
          <p className="text-base leading-relaxed text-slate-600 sm:text-lg dark:text-slate-300">
            SBOMForge parses lockfiles and manifests across 9 ecosystems, uncovers first-party modules, vendored code, and undeclared AST imports, and emits schema-validated CycloneDX 1.7/1.6 and SPDX 2.3 documents with separate VDR/VEX reports.
          </p>
          <div className="flex flex-wrap gap-3 pt-2">
            <Link
              to="/scan"
              className="inline-flex items-center gap-2 rounded-lg bg-sky-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-sky-700"
            >
              Scan a project
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
            <Link
              to="/history"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-5 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              View History &amp; Diff
            </Link>
            <Link
              to="/docs"
              className="inline-flex items-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white"
            >
              CLI &amp; CI Setup
            </Link>
          </div>
        </div>
      </section>

      <section className="grid gap-4 md:grid-cols-3">
        {[
          {
            icon: FileCode2,
            title: 'In-House & Unmanaged Code',
            desc: 'Detects first-party modules (git commit, SHA-256), vendored assets, JAR metadata, and undeclared Python/JS/TS AST imports via tree-sitter.',
          },
          {
            icon: Lock,
            title: 'Private Package Isolation',
            desc: 'Internal namespaces and registries declared in sbomforge.yaml are tagged first-party and never sent to OSV.dev or any external API.',
          },
          {
            icon: Zap,
            title: 'Strict Standards & Speed',
            desc: 'Validates every CycloneDX 1.7/1.6 (JSON/XML) and SPDX 2.3 (JSON/tag-value) document against official schemas with NTIA minimum-element checks.',
          },
        ].map(({ icon: Icon, title, desc }) => (
          <div
            key={title}
            className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
          >
            <Icon className="h-5 w-5 text-sky-600 dark:text-sky-400" aria-hidden="true" />
            <h2 className="mt-3 text-base font-semibold">{title}</h2>
            <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">{desc}</p>
          </div>
        ))}
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between gap-4">
          <h2 className="text-lg font-semibold">Supported Ecosystems (Custom Built-in Parsers)</h2>
          <span className="inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
            <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
            Zero project code execution by default
          </span>
        </div>
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {ECOSYSTEMS.map((eco) => (
            <div
              key={eco.name}
              className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 dark:border-slate-800 dark:bg-slate-950"
            >
              <div className="flex items-center gap-2 text-sm font-semibold">
                <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                {eco.name}
              </div>
              <p className="mt-1 font-mono text-xs text-slate-600 dark:text-slate-400">{eco.files}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
