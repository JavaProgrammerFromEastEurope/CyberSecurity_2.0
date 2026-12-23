FROM docker.io/library/python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY doctor.py /opt/doctor.py
USER 10001:10001
ENTRYPOINT ["python", "-B", "/opt/doctor.py"]
