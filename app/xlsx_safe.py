"""Excel exports: user-typed text must never be read as a formula by the admin's spreadsheet app."""


def xl(value):
    """Cell value that can't start a formula. Phone numbers such as +919876543210 are left as they are."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in '=@\t\r\n' or (value[0] in '+-' and not value[1:].replace(' ', '').isdigit()):
        return "'" + value
    return value


def xl_row(values):
    return [xl(v) for v in values]
