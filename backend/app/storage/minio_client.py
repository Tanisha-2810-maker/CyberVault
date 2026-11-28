import io
import os
import logging
from typing import Optional
from minio import Minio
from minio.error import S3Error
from app.core.config import settings

logger = logging.getLogger("cybervault.storage")

class StorageService:
    def __init__(self):
        self.bucket_name = settings.MINIO_BUCKET_NAME
        self.use_minio = settings.STORAGE_BACKEND.lower() == "minio"
        self.local_dir = settings.STORAGE_LOCAL_DIR
        self.minio_client: Optional[Minio] = None

        if self.use_minio:
            try:
                self.minio_client = Minio(
                    settings.MINIO_ENDPOINT,
                    access_key=settings.MINIO_ROOT_USER,
                    secret_key=settings.MINIO_ROOT_PASSWORD,
                    secure=settings.MINIO_USE_SSL
                )
                # Verify bucket exists, if not attempt creation
                if not self.minio_client.bucket_exists(self.bucket_name):
                    self.minio_client.make_bucket(self.bucket_name)
                    logger.info(f"Created MinIO private bucket: {self.bucket_name}")
            except Exception as e:
                logger.warning(f"Could not connect to MinIO at {settings.MINIO_ENDPOINT}: {e}. Falling back to encrypted local storage.")
                self.use_minio = False
        
        if not self.use_minio:
            os.makedirs(self.local_dir, exist_ok=True)
            logger.info(f"Initialized local encrypted storage fallback at {self.local_dir}")

    def upload_encrypted_file(self, object_key: str, data: bytes, content_type: str = "application/octet-stream") -> int:
        """
        Store encrypted bytes into object storage.
        Notice: Only encrypted ciphertext is received and stored.
        """
        if self.use_minio and self.minio_client:
            try:
                data_stream = io.BytesIO(data)
                self.minio_client.put_object(
                    bucket_name=self.bucket_name,
                    object_name=object_key,
                    data=data_stream,
                    length=len(data),
                    content_type=content_type
                )
                return len(data)
            except Exception as e:
                logger.error(f"MinIO put_object failed for {object_key}: {e}. Storing to local fallback.")
                return self._upload_local(object_key, data)
        else:
            return self._upload_local(object_key, data)

    def download_encrypted_file(self, object_key: str) -> bytes:
        """Retrieve encrypted bytes from object storage."""
        if self.use_minio and self.minio_client:
            try:
                response = self.minio_client.get_object(self.bucket_name, object_key)
                try:
                    return response.read()
                finally:
                    response.close()
                    response.release_conn()
            except Exception as e:
                logger.warning(f"MinIO get_object failed for {object_key}: {e}. Attempting local fallback.")
                return self._download_local(object_key)
        else:
            return self._download_local(object_key)

    def delete_encrypted_file(self, object_key: str) -> bool:
        """Remove encrypted object from object storage."""
        success = False
        if self.use_minio and self.minio_client:
            try:
                self.minio_client.remove_object(self.bucket_name, object_key)
                success = True
            except Exception as e:
                logger.error(f"MinIO remove_object failed for {object_key}: {e}")
        
        # Also clean up local file if it exists
        local_path = os.path.join(self.local_dir, object_key)
        if os.path.exists(local_path):
            try:
                os.remove(local_path)
                success = True
            except OSError:
                pass

        return success

    def _safe_local_path(self, object_key: str) -> str:
        base_real = os.path.realpath(self.local_dir)
        target_real = os.path.realpath(os.path.join(base_real, object_key))
        if not target_real.startswith(base_real + os.sep) and target_real != base_real:
            raise ValueError("Invalid object key: path traversal detected")
        return target_real

    def _upload_local(self, object_key: str, data: bytes) -> int:
        file_path = self._safe_local_path(object_key)
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        with open(file_path, "wb") as f:
            f.write(data)
        return len(data)

    def _download_local(self, object_key: str) -> bytes:
        file_path = self._safe_local_path(object_key)
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Encrypted object {object_key} not found")
        with open(file_path, "rb") as f:
            return f.read()

storage_service = StorageService()
