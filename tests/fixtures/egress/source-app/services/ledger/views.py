# FIXTURE (vulnerable by design, second language). The framework turns a row into JSON
# without asking whose row it is.
from django.http import JsonResponse


def statement_totals(request, statement_no):
    row = Statement.objects.get(no=statement_no)
    return JsonResponse({"no": row.no, "total": str(row.total)})
