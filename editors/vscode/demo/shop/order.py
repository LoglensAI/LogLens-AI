from prices import total

ORDERS = [["tea", "tea"], ["pot", "tea"], ["tea", "cup"]]

for number, names in enumerate(ORDERS, 1):
    print("order", number, "costs", total(names))
