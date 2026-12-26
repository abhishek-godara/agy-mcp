@{
    Severity = @(
        'Error'
        'Warning'
    )
    ExcludeRules = @(
        # Operational scripts are interactive CLI tools that print colored status output.
        'PSAvoidUsingWriteHost'
    )
}
