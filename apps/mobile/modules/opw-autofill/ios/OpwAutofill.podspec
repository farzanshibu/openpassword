Pod::Spec.new do |s|
  s.name           = 'OpwAutofill'
  s.version        = '0.1.0'
  s.summary        = 'OpenPassword autofill bridge (iOS AutoFill index + identities)'
  s.description    = 'Writes the encrypted autofill index shared with the OpenPassword AutoFill extension.'
  s.author         = 'OpenPassword'
  s.homepage       = 'https://github.com/'
  s.platforms      = { :ios => '17.0' }
  s.source         = { git: '' }
  s.static_framework = true
  s.dependency 'ExpoModulesCore'
  s.frameworks = 'AuthenticationServices', 'LocalAuthentication', 'CryptoKit', 'Security'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.source_files = "*.swift"
end
