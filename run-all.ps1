param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Args)
& "$PSScriptRoot\bpd.ps1" run-all @Args
