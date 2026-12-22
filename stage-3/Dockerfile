FROM python:3.12-slim
WORKDIR /app
COPY fleet.py planner.py server.py store.py validation.py versions.py ./
COPY dashboard/index.html ./dashboard/index.html
ENV PORT=8080 EXPOSURE_DB=/data/exposure.sqlite
RUN mkdir /data && chown 65534:65534 /data
USER 65534:65534
CMD ["python", "-B", "server.py"]
