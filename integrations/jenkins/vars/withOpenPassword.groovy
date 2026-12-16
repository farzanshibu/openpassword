/**
 * Runs a block with the opw command-line tool on PATH and a service account token in the environment.
 *
 *   withOpenPassword(credentialsId: 'openpassword-token', downloadBaseUrl: 'https://files.example.com/opw/0.1.0') {
 *     sh 'opw run --environment api --vault CI -- ./deploy.sh'
 *   }
 *
 * credentialsId    a "Secret text" credential holding the token (required)
 * downloadBaseUrl  where opw-<os>-<arch> and SHA256SUMS are (default: env OPW_DOWNLOAD_BASE_URL; empty: opw is preinstalled)
 * sha256           expected checksum of the binary for this agent (recommended)
 *
 * Unix agents only. `opw run` masks secrets in its command's output; `opw read` prints them as they are.
 *
 * With the OpenPassword plugin installed (integrations/jenkins/plugin), a call with `connect:` goes to the plugin's
 * step of the same name, which this variable would otherwise hide:
 *
 *   withOpenPassword(connect: 'openpassword-connect', secrets: [[envVar: 'DB_PASSWORD', ref: 'opw://CI/db/password']]) { … }
 */
def call(Map args = [:], Closure body) {
  if (args.connect) {
    return steps.withOpenPassword(args, body)
  }
  if (!args.credentialsId) {
    error 'withOpenPassword: credentialsId is required (or connect:, with the OpenPassword plugin)'
  }
  def dir = "${pwd(tmp: true)}/openpassword-${env.BUILD_NUMBER}-${UUID.randomUUID()}"
  def bin = "${dir}/bin"
  // Text written by whoever opened the change: `opw run` would follow an opw:// reference found in it.
  def outsiderText = ['CHANGE_TITLE', 'CHANGE_AUTHOR', 'CHANGE_AUTHOR_DISPLAY_NAME', 'CHANGE_AUTHOR_EMAIL', 'GIT_AUTHOR_NAME', 'GIT_COMMITTER_NAME']
  def hidden = []
  for (name in outsiderText) {
    if (env."${name}"?.contains('opw://')) {
      hidden << "${name}="
    }
  }
  try {
    // Parameters travel as environment variables, never as text pasted into a shell script.
    withEnv(["OPW_INSTALL_DIR=${bin}", "OPW_DOWNLOAD_BASE_URL=${args.downloadBaseUrl ?: env.OPW_DOWNLOAD_BASE_URL ?: ''}", "OPW_SHA256=${args.sha256 ?: env.OPW_SHA256 ?: ''}"]) {
      sh label: 'Install opw', script: libraryResource('org/openpassword/install-opw.sh')
    }
    withCredentials([string(credentialsId: args.credentialsId, variable: 'OPENPASSWORD_SERVICE_ACCOUNT_TOKEN')]) {
      withEnv(["PATH+OPW=${bin}", "OPENPASSWORD_CONFIG_DIR=${dir}/config", 'OPENPASSWORD_KEYCHAIN=0'] + hidden) {
        body()
      }
    }
  } finally {
    // the downloaded binary and opw's encrypted session cache
    withEnv(["OPW_DIR=${dir}"]) {
      sh label: 'Remove opw', script: 'rm -rf "$OPW_DIR"'
    }
  }
}
