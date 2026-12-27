param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Args)
& "$PSScriptRoot\bpd.ps1" web @Args
