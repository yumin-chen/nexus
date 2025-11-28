package main

# Rule: ADR files must live in docs/adr/
deny[msg] {
    file := input.files[_]
    contains(file, "/adr-")
    not startswith(file, "docs/adr/")
    msg := sprintf("ADR file '%s' must be in 'docs/adr/'", [file])
}

# Rule: Must be named adr-XXX-*.md
deny[msg] {
    file := input.files[_]
    startswith(file, "docs/adr/")
    filename := trim_prefix(file, "docs/adr/")
    not regex.match(`^adr-\\d{3}-.*\\.md$`, filename)
    msg := sprintf("ADR file '%s' does not follow the naming convention 'adr-XXX-*.md'", [filename])
}

# Rule: Cannot be modified directly on main branch
deny[msg] {
    input.branch == "main"
    file := input.files[_]
    startswith(file, "docs/adr/")
    msg := sprintf("Changes to ADRs in '%s' are not allowed on the 'main' branch.", [file])
}
