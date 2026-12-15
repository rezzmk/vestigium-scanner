# Records docs/demo.gif: what vestigium would disclose, with zero network
# requests. --dry-run only computes and prints, so the address never leaves
# the machine, but use a throwaway address you own anyway: it is visible
# in the GIF.
#
#   1. Replace you@example.com below with that address.
#   2. cargo build --release && export PATH="$PWD/target/release:$PATH"
#   3. vhs docs/demo.tape        (https://github.com/charmbracelet/vhs)

Output docs/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1100
Set Height 640
Set Padding 18
Set TypingSpeed 45ms
Set Theme "Catppuccin Mocha"

Hide
Type "clear" Enter
Show

Type "# What would a scan disclose, and to whom? Nothing is sent." Enter
Sleep 600ms
Type "vestigium check you@example.com --dry-run" Sleep 400ms Enter
Sleep 4s

Type "clear" Enter
Type "# --deep adds a username sweep: see the candidates before any request" Enter
Sleep 600ms
Type "vestigium check you@example.com --dry-run --deep" Sleep 400ms Enter
Sleep 5s
