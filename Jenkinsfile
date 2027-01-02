// Declarative Jenkins pipeline for SBOMForge (pinned image; zero Trivy / CVE-2026-33634)
// CLI exit codes: 0=ok, 1=error, 2=usage, 3=schema invalid, 4=--fail-on threshold, 5=license policy
pipeline {
  agent {
    docker {
      image 'python:3.13.7-slim'
    }
  }

  parameters {
    choice(name: 'FAIL_ON_SEVERITY', choices: ['high', 'critical', 'medium', 'low'], description: 'Fail build when findings meet or exceed severity')
    booleanParam(name: 'CHECK_VULNS', defaultValue: true, description: 'Query OSV.dev for public third-party PURLs (first-party excluded)')
  }

  environment {
    SBOM_OUT = 'sbom.cdx.json'
    VEX_OUT  = 'sbom.vex.json'
    SPDX_OUT = 'sbom.spdx.json'
    HOME     = "${WORKSPACE}/.home"
  }

  stages {
    stage('Install') {
      steps {
        sh '''
          set -eu
          mkdir -p "${HOME}"
          python -m pip install --user --no-cache-dir "./core" "./cli"
        '''
      }
    }

    stage('Scan & Policy Gate') {
      steps {
        sh '''
          set -eu
          export PATH="${HOME}/.local/bin:${PATH}"
          VULN_FLAG=""
          if [ "${CHECK_VULNS}" = "true" ]; then
            VULN_FLAG="--vulns"
          fi
          GATE_RC=0
          SPDX_RC=0
          sbomforge scan . --format cyclonedx --spec-version 1.7 --output "${SBOM_OUT}" --vex-output "${VEX_OUT}" ${VULN_FLAG} --fail-on "${FAIL_ON_SEVERITY}" || GATE_RC=$?
          sbomforge scan . --format spdx --output "${SPDX_OUT}" || SPDX_RC=$?
          if [ -f "${SBOM_OUT}" ] || [ "${GATE_RC}" -eq 0 ]; then sbomforge validate "${SBOM_OUT}"; fi
          if [ -f "${SPDX_OUT}" ] || [ "${SPDX_RC}" -eq 0 ]; then sbomforge validate "${SPDX_OUT}"; fi
          if [ "${GATE_RC}" -ne 0 ]; then exit "${GATE_RC}"; fi
          exit "${SPDX_RC}"
        '''
      }
    }
  }

  post {
    always {
      archiveArtifacts artifacts: 'sbom.cdx.json, sbom.vex.json, sbom.spdx.json', allowEmptyArchive: true, fingerprint: true
    }
  }
}
