# FIXTURE (vulnerable by design, polyglot). Framework auto-serializer egress:
# Django returns a album as JSON with no authorization on the resolved object.
from django.http import JsonResponse, StreamingHttpResponse


def album_json(request, album_id):
    album = Album.objects.get(pk=album_id)  # no owner/tenant/verification scope
    return JsonResponse({"id": album.id, "content": album.content})


def album_stream(request, album_id):
    return StreamingHttpResponse(stream_album(album_id))
