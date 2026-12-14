# Create the GitHub repo (if missing), init git and push the sync project.
# Token comes from env (LTX_GH_TOKEN) or Git Credential Manager; never printed or saved.
$ErrorActionPreference = 'Stop'
$Root = 'D:\LTX\ltx-github-sync'
$RepoName = 'ltx-data'

$token = $env:LTX_GH_TOKEN
$user = $env:LTX_GH_USER
if (-not $token) {
    $cred = @('protocol=https', 'host=github.com', '') | git credential fill
    $token = ($cred | Where-Object { $_ -like 'password=*' }) -replace '^password=', ''
    $user = ($cred | Where-Object { $_ -like 'username=*' }) -replace '^username=', ''
}
if (-not $token -or -not $user) { throw 'no GitHub credential found' }

$hdr = Join-Path $env:TEMP "ltx-gh-hdr-$PID.txt"
$bodyFile = Join-Path $env:TEMP "ltx-gh-body-$PID.json"
Set-Content -LiteralPath $hdr -Value "Authorization: token $token" -Encoding ascii
Set-Content -LiteralPath $bodyFile -Encoding ascii -Value ('{"name":"' + $RepoName + '","private":false,"description":"LTX catalog snapshot for app sync"}')
try {
    $resp = curl.exe --ssl-no-revoke -sS -m 40 -X POST https://api.github.com/user/repos `
        -H "@$hdr" -H "User-Agent: ltx-sync" -H "Accept: application/vnd.github+json" -d "@$bodyFile"
    $obj = $resp | ConvertFrom-Json
    if ($obj.html_url) {
        "created: $($obj.html_url)"
    } else {
        "repo not created ($($obj.message)); assuming it already exists"
    }
} finally {
    Remove-Item -LiteralPath $hdr -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $bodyFile -Force -ErrorAction SilentlyContinue
}

Set-Location $Root
if (-not (Test-Path "$Root\.git")) { git init -b main | Out-Null }
if ((git remote) -contains 'origin') { git remote remove origin | Out-Null }
git remote add origin "https://github.com/$user/$RepoName.git"
git add -A
git -c user.name="$user" -c user.email="$user@users.noreply.github.com" commit -m "init: catalog sync script + daily GitHub Actions workflow" 2>$null | Out-Null
git push -u origin main 2>&1 | Select-String -Pattern 'main|error|fatal|Everything' | ForEach-Object { $_.Line }
"remote: $(git remote get-url origin)"
"head: $(git rev-parse --short HEAD)"
