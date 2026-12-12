<#
    Parses PowerShell files WITHOUT executing them and reports, as JSON:
      - errors : syntax errors from the PowerShell parser;
      - ps7    : constructs accepted by PowerShell 7 but rejected by Windows PowerShell 5.1
                 (ternary, pipeline chains && ||, ?? / ??=, ?. / ?[]), since the generated scripts and the
                 collector must run on 5.1, the version shipped with Windows Server.
    Used by backend/tests/test_powershell_syntax.py.
    Usage: pwsh -NoProfile -File Test-PSSyntax.ps1 <file> [<file>...]
#>
$ErrorActionPreference = 'Stop'
$results = foreach ($path in $args) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    $ps7 = @($ast.FindAll({
                param($n)
                $t = $n.GetType().Name
                ($t -eq 'TernaryExpressionAst') -or ($t -eq 'PipelineChainAst') -or
                ($t -eq 'BinaryExpressionAst' -and "$($n.Operator)" -eq 'QuestionQuestion') -or
                ($t -eq 'AssignmentStatementAst' -and "$($n.Operator)" -eq 'QuestionQuestionEquals') -or
                (($t -eq 'MemberExpressionAst' -or $t -eq 'InvokeMemberExpressionAst' -or $t -eq 'IndexExpressionAst') -and $n.NullConditional)
            }, $true) | ForEach-Object { [ordered]@{ line = $_.Extent.StartLineNumber; message = "Syntaxe PowerShell 7 uniquement ($($_.GetType().Name))"; text = $_.Extent.Text } })
    [ordered]@{
        file   = $path
        errors = @($errors | ForEach-Object { [ordered]@{ line = $_.Extent.StartLineNumber; message = $_.Message; text = $_.Extent.Text } })
        ps7    = $ps7
    }
}
ConvertTo-Json -InputObject @($results) -Depth 5 -Compress
