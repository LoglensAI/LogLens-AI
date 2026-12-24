PRICES = {"tea": 3, "cup": 7, "pot": 12}


def price(name):
    found = PRICES.get(name)
    return found


def total(names):
    result = 0
    for name in names:
        result += price(name)
    return result
