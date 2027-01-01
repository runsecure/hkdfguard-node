{
  "targets": [
    {
      "target_name": "hkdfguard_certificate",
      "sources": ["native/hkdfguard_certificate.c"],
      "cflags": ["-Wall", "-Wextra", "-Werror", "-Wformat", "-Wformat-security", "-fstack-protector-strong"],
      "conditions": [
        ["OS=='mac'", {
          "xcode_settings": {
            "OTHER_CFLAGS": ["-Wall", "-Wextra", "-Werror", "-Wformat", "-Wformat-security", "-fstack-protector-strong"],
            "MACOSX_DEPLOYMENT_TARGET": "13.0"
          },
          "link_settings": { "libraries": ["-framework CoreFoundation", "-framework Security"] }
        }],
        ["OS=='linux'", {
          "cflags": ["-fstack-clash-protection"],
          "ldflags": ["-Wl,-z,relro", "-Wl,-z,now", "-Wl,-z,noexecstack"],
          "conditions": [
            ["target_arch=='x64'", { "cflags": ["-fcf-protection=full"] }],
            ["target_arch=='arm64'", { "cflags": ["-mbranch-protection=standard"] }]
          ]
        }],
        ["OS=='win'", {
          "msvs_settings": {
            "VCCLCompilerTool": { "WarningLevel": 4, "WarnAsError": "true", "AdditionalOptions": ["/guard:cf", "/Qspectre", "/sdl"] },
            "VCLinkerTool": { "AdditionalOptions": ["/DEPENDENTLOADFLAG:0x800", "/guard:cf"] }
          },
          "conditions": [["target_arch=='x64'", { "msvs_settings": { "VCLinkerTool": { "AdditionalOptions": ["/CETCOMPAT"] } } }]],
          "link_settings": { "libraries": ["crypt32.lib", "ncrypt.lib"] }
        }]
      ]
    }
  ]
}
