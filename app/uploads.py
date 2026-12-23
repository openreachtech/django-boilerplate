from __future__ import annotations

from django.core.files.uploadhandler import FileUploadHandler, SkipFile


class DropUploadHandler(FileUploadHandler):
    """Drop every file of a form, because the CSRF check reads a form before it refuses one."""

    def new_file(self, *args, **kwargs) -> None:
        raise SkipFile

    def receive_data_chunk(self, raw_data: bytes, start: int) -> None:
        return None

    def file_complete(self, file_size: int) -> None:
        return None
