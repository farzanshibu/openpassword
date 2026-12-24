Pod::Spec.new do |s|
  s.name           = 'OpwSystem'
  s.version        = '0.1.0'
  s.summary        = 'OpenPassword system integrations (Spotlight, location, expiry alerts, Apple Watch)'
  s.description    = 'Spotlight entries, one-shot location, local notifications and the link to the Apple Watch app.'
  s.author         = 'OpenPassword'
  s.homepage       = 'https://github.com/'
  s.platforms      = { :ios => '17.0' }
  s.source         = { git: '' }
  s.static_framework = true
  s.dependency 'ExpoModulesCore'
  s.frameworks = 'CoreSpotlight', 'CoreLocation', 'UserNotifications', 'WatchConnectivity', 'CryptoKit'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.source_files = "*.swift"
end
