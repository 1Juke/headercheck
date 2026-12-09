def find_missing_headers(headers, wanted):
    missing = []
    for name in wanted:
        if name not in headers:
            missing.append(name)
    return missing