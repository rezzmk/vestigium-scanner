# Records docs/demo.gif: what vestigium would disclose, with zero network
# requests. --dry-run only computes and prints, so the address never leaves
# the machine; it is still visible in the GIF, so only use one you own.
#
#   cargo build --release && PATH="$PWD/target/release:$PATH" vhs docs/demo.tape
#   (vhs: https://github.com/charmbracelet/vhs)

Output docs/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1640
Set Height 500
Set Padding 18
Set TypingSpeed 45ms
Set Theme "Catppuccin Mocha"

Hide
Type "clear" Enter
Show

Type "# What would a scan disclose, and to whom? Nothing is sent." Enter
Sleep 600ms
Type "vestigium check rezzmk@protonmail.com --dry-run" Sleep 400ms Enter
Sleep 4s

Type "clear" Enter
Type "# --deep adds a username sweep: see the candidates before any request" Enter
Sleep 600ms
Type "vestigium check rezzmk@protonmail.com --dry-run --deep" Sleep 400ms Enter
Sleep 5s
