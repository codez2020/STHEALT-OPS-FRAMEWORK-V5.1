$content = Get-Content "C:\Users\GW\Desktop\PEN\Modules\_temp_section.ps1" -Raw
$inStr = $false
$strChar = ''
$stack = New-Object System.Collections.ArrayList

for ($i = 0; $i -lt $content.Length; $i++) {
    $ch = $content[$i]
    if ($inStr) {
        if ($ch -eq $strChar -and $content[$i-1] -ne $strChar) {
            $inStr = $false
        } elseif ($ch -eq '`') {
            $i++
        }
    } else {
        if ($ch -eq "'" -or $ch -eq '"') {
            $inStr = $true
            $strChar = $ch
        } elseif ($ch -eq '{') {
            $null = $stack.Add($i)
        } elseif ($ch -eq '}') {
            if ($stack.Count -gt 0) {
                $stack.RemoveAt($stack.Count - 1)
            } else {
                Write-Host "Unmatched } at position $i"
                Write-Host "Context: " $content.Substring([Math]::Max(0,$i-20),40)
                exit 1
            }
        }
    }
}

Write-Host "Unmatched braces: $($stack.Count)"
for ($j = 0; $j -lt $stack.Count; $j++) {
    $pos = $stack[$j]
    $preceding = $content.Substring(0, $pos + 1)
    $lineNum = ($preceding -split "`n").Count
    $context = $content.Substring($pos, [Math]::Min(50, $content.Length - $pos - 1))
    Write-Host "  #$j at line $lineNum : $context"
}
