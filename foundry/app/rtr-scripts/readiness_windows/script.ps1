# readiness_windows: starts the System Readiness checks on this system, or hands its last result to a Fusion SOAR workflow.
# Input, one JSON text: {"action": "start" or "read", "tool_path": "folder of the tool"}. Output: one JSON line, see output_schema.json.
$ErrorActionPreference = 'Stop'
$folder = Join-Path $env:ProgramData 'SystemReadiness'
$out = [ordered]@{ status = ''; passed = $false; system = $env:COMPUTERNAME; os = ''; checked_at = ''; age_hours = -1; blocked_count = 0; warning_count = 0; blocked = ''; warnings = ''; fix = ''; report = '' }
try {
	$in = if ($args[0]) { ConvertFrom-Json $args[0] } else { $null }
	if ($in.action -eq 'start') {
		$tool = "$($in.tool_path)".TrimEnd('\')
		if ($tool -notmatch '^([A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)') { throw 'tool_path has to be a full path, such as C:\Tools\SystemReadiness or \\server\share\SystemReadiness.' }
		$python = "$tool\runtime\python.exe"
		if (-not (Test-Path -LiteralPath $python)) { throw "There is no System Readiness in $tool, or this system's computer account cannot read it." }
		# the checks take minutes and a workflow step does not wait that long, so they run on their own and a later step reads the result
		$null = Start-Process -FilePath $python -ArgumentList @('-E', '-s', '-B', "`"$tool\tools\readiness.py`"", '--scheduled', '--now') -WindowStyle Hidden -PassThru
		$out.status = 'started'
	} elseif ($in.action -eq 'read') {
		$file = Join-Path $folder 'last.json'
		if (-not (Test-Path -LiteralPath $file)) {
			$out.status = 'missing'
			$out.fix = 'System Readiness has not finished a run on this system yet.'
		} else {
			# anyone can put a file in ProgramData, so only one written by the system or an admin counts
			$owner = (Get-Acl -LiteralPath $file).GetOwner([Security.Principal.SecurityIdentifier]).Value
			if ($owner -notin 'S-1-5-18', 'S-1-5-32-544') {
				$out.status = 'untrusted'
				$out.fix = "The result on this system was not written by the system account. Look into $file, then run the checks again."
			} else {
				$last = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
				foreach ($name in 'status', 'system', 'os', 'blocked', 'warnings', 'fix', 'report') { $out[$name] = "$($last.$name)" }
				$out.passed = $last.passed -eq $true -and $last.status -eq 'passed'
				$out.blocked_count = [int]$last.blocked_count
				$out.warning_count = [int]$last.warning_count
				# newer PowerShell turns a date text into a date by itself
				$when = if ($last.checked_at -is [datetime]) { [DateTimeOffset]$last.checked_at } else { [DateTimeOffset]::Parse($last.checked_at, [Globalization.CultureInfo]::InvariantCulture) }
				$out.checked_at = $when.ToString('yyyy-MM-ddTHH:mm:sszzz')
				$out.age_hours = [int][Math]::Floor(([DateTimeOffset]::UtcNow - $when).TotalHours)
			}
		}
	} else {
		throw 'action has to be start or read.'
	}
} catch {
	$out.status = 'error'
	$out.passed = $false
	$out.fix = "$_"
}
ConvertTo-Json -InputObject $out -Compress
