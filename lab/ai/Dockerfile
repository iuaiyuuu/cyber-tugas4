FROM python:3.12-slim-bookworm
RUN pip install --no-cache-dir scikit-learn==1.6.1 skl2onnx==1.18.0 onnx==1.17.0 onnxruntime==1.20.1 shap==0.46.0 numpy==2.0.2 protobuf==5.29.3 fastapi==0.115.6 uvicorn==0.34.0
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONWARNINGS=ignore
WORKDIR /app
COPY pipeline ./pipeline
COPY ai ./ai
