<#
.SYNOPSIS
  TraceGate R39–R44 Read-Only Windows Runner (Zero Prior File Deletion + Uncut 4-Stage R44 Measurement vs. Verdict Screen)
.DESCRIPTION
  Runs strictly in READ-ONLY mode on local capture directories and writes generated JSON/HTML
  outputs to %TEMP% (or -OutDir) without deleting prior files. Never modifies native-gate.mjs, 50ms budget, or raw evidence.
#>
[CmdletBinding()]
param(
  [switch]$R44LiveDemo,
  [switch]$R44SyntheticPreview,
  [switch]$JudgeFirstScreen,
  [switch]$RequireLiveSingleRun,
  [switch]$Preflight,
  [switch]$KeylessSyntheticDemo,
  [switch]$VerifyReproParity,
  [string]$ReceiptPathA = '',
  [string]$ReceiptPathB = '',
  [switch]$VerifyLiveContinuity,
  [string]$MintDisplayCardTo = '',
  [string]$GenerateScreenTemplate = '',
  [string]$SingleCaseDir = $env:TG_SINGLE_CASE_DIR,
  [string]$SingleNowrapDir = '',
  [string]$GuestManifestPath = '',
  [string]$DisplayCardPath = '',
  [string]$GuestDisplayCardPath = '',
  [string]$HostDisplayCardPath = '',
  [switch]$RequireVisibleDisplay,
  [switch]$SkipVisibleDisplay,
  [string]$ReceiptPath = '',
  [string]$VerifyReceiptPath = '',
  [string]$HistoricalReference = '',
  [string[]]$PriorReceipts = @(),
  [string]$ScreenObservationPath = '',
  [string]$VideoFilePath = '',
  [string[]]$PriorVideoSha256s = @(),
  [string]$ExpectedSession = '',
  [switch]$AllowArchived,
  [string]$Wave3Root = $env:TG_WAVE3_ROOT,
  [string]$Wave4Root = $env:TG_WAVE4_ROOT,
  [string]$Wave3NowrapRoot = $env:TG_WAVE3_NOWRAP_ROOT,
  [string]$Wave4NowrapRoot = $env:TG_WAVE4_NOWRAP_ROOT,
  [string]$ReferencePath = '',
  [string]$OutDir = '',
  [switch]$AuditReferenceOnly,
  [switch]$NoReferenceCompare,
  [switch]$NoTempContrast,
  [switch]$OpenReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$KitRoot = $PSScriptRoot
$GatePath = Join-Path $KitRoot 'native-gate.mjs'
$WrapperPath = Join-Path $KitRoot 'r39-host-verify-wrapper.mjs'
$ContinuityScript = Join-Path $KitRoot 'r39-live-run-continuity-verifier.mjs'
$PreflightScript = Join-Path $KitRoot 'r39-preflight-and-repro.mjs'
$JudgeOverviewScript = Join-Path $KitRoot 'r42-first-time-judge-overview.mjs'
$R44DemoScript = Join-Path $KitRoot 'r44-measurement-verdict-demo.mjs'
$DefaultRefPath = Join-Path $KitRoot 'measured-reference.json'
$PinnedGateSha = '7765b10d78f3876484be09bde3188539d25dc42b0e737a9d6789d49ea165a35f'

if (-not (Test-Path -LiteralPath $GatePath)) {
  throw "Missing native-gate.mjs at $GatePath"
}
$ActualGateSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $GatePath).Hash.ToLowerInvariant()
if ($ActualGateSha -ne $PinnedGateSha) {
  throw "native-gate.mjs SHA-256 mismatch: expected $PinnedGateSha, got $ActualGateSha"
}

if ($R44LiveDemo -or $R44SyntheticPreview) {
  $R44Out = if ([string]::IsNullOrWhiteSpace($OutDir)) {
    Join-Path ([System.IO.Path]::GetTempPath()) ("tracegate-r44-demo-" + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
  } else {
    $OutDir
  }
  $R44Args = @($R44DemoScript, '--gate', $GatePath, '--out-dir', $R44Out)
  if ($R44SyntheticPreview) {
    $R44Args += @('--synthetic-preview')
  } else {
    if ([string]::IsNullOrWhiteSpace($SingleCaseDir)) {
      throw 'Pass -SingleCaseDir <capture_folder> with -R44LiveDemo'
    }
    $R44Args += @('--case-dir', $SingleCaseDir)
    if (-not [string]::IsNullOrWhiteSpace($SingleNowrapDir)) {
      $R44Args += @('--nowrap-dir', $SingleNowrapDir)
    }
    if (-not [string]::IsNullOrWhiteSpace($DisplayCardPath)) {
      $R44Args += @('--display-card', $DisplayCardPath)
    }
    if (-not $SkipVisibleDisplay) {
      $R44Args += @('--require-visible-display')
    }
  }
  & node @R44Args
  $Rc = $LASTEXITCODE
  if ($Rc -ne 0) { exit $Rc }
  $R44Html = Join-Path $R44Out 'r44-live-target-demo-screen.html'
  if ($OpenReport -and (Test-Path -LiteralPath $R44Html)) {
    Start-Process -FilePath $R44Html
  }
  exit 0
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $OutDir = Join-Path ([System.IO.Path]::GetTempPath()) 'tracegate-r39-demo'
}

if (-not [string]::IsNullOrWhiteSpace($GenerateScreenTemplate)) {
  & node $ContinuityScript '--generate-observation-template' $GenerateScreenTemplate
  exit $LASTEXITCODE
}

if (-not [string]::IsNullOrWhiteSpace($MintDisplayCardTo)) {
  if ([string]::IsNullOrWhiteSpace($SingleCaseDir)) {
    throw 'Pass -SingleCaseDir <capture_folder> with -MintDisplayCardTo <output_card_path>'
  }
  & node $ContinuityScript '--case-dir' $SingleCaseDir '--mint-display-card-to' $MintDisplayCardTo
  exit $LASTEXITCODE
}

if ($JudgeFirstScreen) {
  $JudgeArgs = @($JudgeOverviewScript, '--out-dir', $OutDir)
  if (-not [string]::IsNullOrWhiteSpace($ReceiptPath)) {
    $JudgeArgs += @('--single-receipt', $ReceiptPath)
  }
  if ($RequireLiveSingleRun) {
    $JudgeArgs += @('--require-live-single-run', '--strict-exit')
  }
  & node @JudgeArgs
  $Rc = $LASTEXITCODE
  $JudgeHtml = Join-Path $OutDir 'r42-judge-first-screen.html'
  if ($OpenReport -and (Test-Path -LiteralPath $JudgeHtml)) {
    Start-Process -FilePath $JudgeHtml
  }
  exit $Rc
}

if ($Preflight) {
  & node $PreflightScript '--preflight'
  exit $LASTEXITCODE
}

if ($VerifyReproParity) {
  $ParityArgs = @($PreflightScript, '--verify-repro-parity')
  if (-not [string]::IsNullOrWhiteSpace($ReceiptPathA) -and -not [string]::IsNullOrWhiteSpace($ReceiptPathB)) {
    $ParityArgs += @('--receipt-a', $ReceiptPathA, '--receipt-b', $ReceiptPathB)
  }
  & node @ParityArgs
  exit $LASTEXITCODE
}

if ($KeylessSyntheticDemo) {
  & node $PreflightScript '--keyless-synthetic-demo' '--out-dir' $OutDir
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  $SynthHtml = Join-Path $OutDir 's1-synthetic-pass-compare.html'
  if ($OpenReport -and (Test-Path -LiteralPath $SynthHtml)) {
    Start-Process -FilePath $SynthHtml
  }
  exit 0
}

if ($VerifyLiveContinuity) {
  if ([string]::IsNullOrWhiteSpace($SingleCaseDir)) {
    throw 'Pass -SingleCaseDir <capture_folder> with -VerifyLiveContinuity'
  }
  $EffReceipt = if ([string]::IsNullOrWhiteSpace($ReceiptPath)) {
    Join-Path $OutDir 'r39-verification-receipt.json'
  } else {
    $ReceiptPath
  }
  $EffHist = if ([string]::IsNullOrWhiteSpace($HistoricalReference)) {
    $DefaultRefPath
  } else {
    $HistoricalReference
  }
  $ContArgs = @(
    $ContinuityScript,
    '--gate', $GatePath,
    '--case-dir', $SingleCaseDir,
    '--receipt', $EffReceipt,
    '--out-dir', $OutDir
  )
  if (-not [string]::IsNullOrWhiteSpace($SingleNowrapDir)) {
    $ContArgs += @('--nowrap-dir', $SingleNowrapDir)
  }
  if (-not [string]::IsNullOrWhiteSpace($GuestManifestPath)) {
    $ContArgs += @('--guest-manifest', $GuestManifestPath)
  }
  if (-not [string]::IsNullOrWhiteSpace($GuestDisplayCardPath)) {
    $ContArgs += @('--guest-display-card', $GuestDisplayCardPath)
  }
  if (-not [string]::IsNullOrWhiteSpace($HostDisplayCardPath)) {
    $ContArgs += @('--host-display-card', $HostDisplayCardPath)
  }
  if ($SkipVisibleDisplay) {
    $ContArgs += @('--skip-visible-display')
  }
  if (Test-Path -LiteralPath $EffHist) {
    $ContArgs += @('--historical-reference', $EffHist)
  }
  foreach ($pr in $PriorReceipts) {
    if (-not [string]::IsNullOrWhiteSpace($pr)) {
      $ContArgs += @('--prior-receipt', $pr)
    }
  }
  if (-not [string]::IsNullOrWhiteSpace($ScreenObservationPath)) {
    $ContArgs += @('--screen-observation', $ScreenObservationPath)
  }
  if (-not [string]::IsNullOrWhiteSpace($VideoFilePath)) {
    $ContArgs += @('--video-file', $VideoFilePath)
  }
  foreach ($pv in $PriorVideoSha256s) {
    if (-not [string]::IsNullOrWhiteSpace($pv)) {
      $ContArgs += @('--prior-video-sha256', $pv)
    }
  }
  if (-not [string]::IsNullOrWhiteSpace($ExpectedSession)) {
    $ContArgs += @('--expected-session', $ExpectedSession)
  }
  if ($AllowArchived) {
    $ContArgs += @('--allow-archived')
  }

  & node @ContArgs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  $ContHtml = Join-Path $OutDir 'r39-continuity-audit.html'
  if ($OpenReport -and (Test-Path -LiteralPath $ContHtml)) {
    Start-Process -FilePath $ContHtml
  }
  exit 0
}

if (-not [string]::IsNullOrWhiteSpace($VerifyReceiptPath)) {
  & node $WrapperPath '--verify-receipt' $VerifyReceiptPath
  exit $LASTEXITCODE
}

$NodeArgs = @(
  $WrapperPath,
  '--gate', $GatePath,
  '--demo-readonly',
  '--demo-banner',
  '--out-dir', $OutDir
)

$ExpectedHtmlName = 'r39-demo-report.html'

if (-not [string]::IsNullOrWhiteSpace($SingleCaseDir)) {
  $ExpectedHtmlName = 'r39-judge-compare.html'
  $NodeArgs += @('--single-case', $SingleCaseDir)
  if (-not [string]::IsNullOrWhiteSpace($SingleNowrapDir)) {
    $NodeArgs += @('--single-nowrap-dir', $SingleNowrapDir)
  }
  if (-not [string]::IsNullOrWhiteSpace($GuestManifestPath)) {
    $NodeArgs += @('--guest-manifest', $GuestManifestPath)
  }
  if (-not [string]::IsNullOrWhiteSpace($DisplayCardPath)) {
    $NodeArgs += @('--display-card', $DisplayCardPath)
  }
  if ($RequireVisibleDisplay) {
    $NodeArgs += @('--require-visible-display')
  }
  if ($NoTempContrast) {
    $NodeArgs += @('--with-temp-contrast', 'none')
  }
} elseif ($AuditReferenceOnly -or ([string]::IsNullOrWhiteSpace($Wave3Root) -and [string]::IsNullOrWhiteSpace($Wave4Root))) {
  $RefToAudit = if ([string]::IsNullOrWhiteSpace($ReferencePath)) { $DefaultRefPath } else { $ReferencePath }
  Write-Host '[TraceGate R39] No live capture paths supplied; running READ-ONLY offline measured-reference.json audit...' -ForegroundColor Yellow
  $NodeArgs += @('--audit-reference', $RefToAudit)
} else {
  if (-not [string]::IsNullOrWhiteSpace($Wave3Root)) {
    $NodeArgs += @('--wave3-root', $Wave3Root)
  }
  if (-not [string]::IsNullOrWhiteSpace($Wave3NowrapRoot)) {
    $NodeArgs += @('--wave3-nowrap-root', $Wave3NowrapRoot)
  }
  if (-not [string]::IsNullOrWhiteSpace($Wave4Root)) {
    $NodeArgs += @('--wave4-root', $Wave4Root)
  }
  if (-not [string]::IsNullOrWhiteSpace($Wave4NowrapRoot)) {
    $NodeArgs += @('--wave4-nowrap-root', $Wave4NowrapRoot)
  }
  if (-not $NoReferenceCompare) {
    $RefToCompare = if ([string]::IsNullOrWhiteSpace($ReferencePath)) { $DefaultRefPath } else { $ReferencePath }
    if (Test-Path -LiteralPath $RefToCompare) {
      $NodeArgs += @('--reference', $RefToCompare)
    }
  }
}

& node @NodeArgs
if ($LASTEXITCODE -ne 0) {
  exit $LASTEXITCODE
}

$HtmlOut = Join-Path $OutDir $ExpectedHtmlName
if ($OpenReport -and (Test-Path -LiteralPath $HtmlOut)) {
  Start-Process -FilePath $HtmlOut
}
exit 0
