FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 DATABASE_PATH=/data/uptimehub.db
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir $(grep -v pytest requirements.txt)
COPY uptimehub uptimehub
RUN useradd -m app && mkdir /data && chown app /data
USER app
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health')"
CMD ["python", "-m", "uptimehub"]
