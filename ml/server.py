import asyncio
import threading
import time
import uuid
from concurrent import futures
from typing import Any, Dict, List, Optional

import grpc

import ml_service_pb2
import ml_service_pb2_grpc
import torch
from loguru import logger

from scanners.llm_guard_scanner import LLMGuardScanner, _parse_settings

SCAN_RETENTION_SECONDS = 3600  # Keep completed scans for 1 hour
SCAN_CLEANUP_INTERVAL_SECONDS = 300  # Clean up every 5 minutes
SCAN_STALE_TIMEOUT_SECONDS = 1800  # Consider running scans stale after 30 minutes
MAX_RUNNING_SCANS = 10  # Maximum concurrent scans


class MlServiceServicer(ml_service_pb2_grpc.MlServiceServicer):
    def __init__(self):
        logger.info("Initializing ML Service (GPU-ONLY mode)...")
        if not torch.cuda.is_available():
            logger.critical(''
                "FATAL: No NVIDIA GPU detected (torch.cuda.is_available() == False)."
            )
            raise SystemExit(1)

        gpu_name = torch.cuda.get_device_name(0)
        gpu_mem = torch.cuda.get_device_properties(0).total_memory / (1024**3)
        logger.info(f"NVIDIA GPU detected: {gpu_name} ({gpu_mem:.1f} GB)")

        device = "cuda"
        logger.info(f"Using device: {device}")
        try:
            self.llm_guard = LLMGuardScanner(device=device)
        except Exception as e:
            logger.critical(
                f"FATAL: LLM Guard failed to initialize on GPU: {e}"
            )
            raise SystemExit(1) from e

        self.running_scans: Dict[str, dict] = {}
        self._scans_lock = threading.Lock()
        self._cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self._cleanup_thread.start()

        logger.info(
            "ML Service initialized successfully — GPU-ONLY with REAL LLM Guard ML models"
        )

    def _cleanup_loop(self):
        """Background thread to clean up old scans"""
        while True:
            time.sleep(SCAN_CLEANUP_INTERVAL_SECONDS)
            self._cleanup_old_scans()

    def _cleanup_old_scans(self):
        """Remove old scans and mark stale running scans as failed"""
        now = time.time()
        scans_to_remove = []
        stale_scans = []

        with self._scans_lock:
            for scan_id, scan_data in self.running_scans.items():
                status = scan_data["status"]
                created_at = scan_data.get("created_at", 0)
                completed_at = scan_data.get("completed_at")

                if status in ("completed", "failed", "cancelled"):
                    if completed_at and now - completed_at > SCAN_RETENTION_SECONDS:
                        scans_to_remove.append(scan_id)

                elif status in ("running", "queued"):
                    if now - created_at > SCAN_STALE_TIMEOUT_SECONDS:
                        stale_scans.append(scan_id)

            for scan_id in stale_scans:
                self.running_scans[scan_id].update(
                    {
                        "status": "failed",
                        "error_message": "Scan timed out (stale)",
                        "completed_at": now,
                    }
                )
                logger.warning(f"Marked stale scan as failed: {scan_id}")

            for scan_id in scans_to_remove:
                del self.running_scans[scan_id]
                logger.debug(f"Cleaned up old scan: {scan_id}")

        if stale_scans:
            logger.info(f"Marked {len(stale_scans)} stale scan(s) as failed")
        if scans_to_remove:
            logger.info(f"Cleaned up {len(scans_to_remove)} old scan(s)")

    def _get_active_scan_count(self) -> int:
        """Count scans that are queued or running"""
        with self._scans_lock:
            return sum(
                1
                for s in self.running_scans.values()
                if s["status"] in ("queued", "running")
            )

    def HealthCheck(self, request, context):
        """Health check endpoint — confirms real LLM Guard is loaded"""
        return ml_service_pb2.HealthResponse(
            healthy=True,
            version="0.2.0-llmguard-advanced",
            available_input_scanners=LLMGuardScanner.get_available_input_scanners(),
            available_output_scanners=LLMGuardScanner.get_available_output_scanners(),
        )

    def ScanPrompt(self, request, context):
        """Scan a prompt using LLM Guard"""
        start_time = time.time()

        if not request.prompt:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Prompt cannot be empty")
            return ml_service_pb2.ScanResponse()

        if len(request.prompt) > 32 * 1024:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Prompt exceeds maximum length of 32KB")
            return ml_service_pb2.ScanResponse()

        try:
            result = self.llm_guard.scan_prompt(
                prompt=request.prompt,
                check_injection=request.check_injection,
                check_toxicity=request.check_toxicity,
                check_pii=request.check_pii,
                sanitize=request.sanitize,
            )

            latency_ms = int((time.time() - start_time) * 1000)

            threats = [
                ml_service_pb2.Threat(
                    threat_type=t["type"],
                    confidence=t["confidence"],
                    description=t["description"],
                    severity=t["severity"],
                )
                for t in result.get("threats", [])
            ]

            return ml_service_pb2.ScanResponse(
                safe=result["safe"],
                sanitized_prompt=result.get("sanitized_prompt", ""),
                risk_score=result.get("risk_score", 0.0),
                threats=threats,
                latency_ms=latency_ms,
            )

        except Exception as e:
            logger.error(f"Error scanning prompt: {e}")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details(f"Scan failed: {str(e)}")
            return ml_service_pb2.ScanResponse()

    def ScanOutput(self, request, context):
        """Scan LLM output using LLM Guard"""
        start_time = time.time()

        if not request.output:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Output cannot be empty")
            return ml_service_pb2.OutputScanResponse()

        try:
            result = self.llm_guard.scan_output(
                output=request.output, original_prompt=request.original_prompt or None
            )

            latency_ms = int((time.time() - start_time) * 1000)

            issues = [
                ml_service_pb2.OutputIssue(
                    issue_type=i["type"],
                    description=i["description"],
                    severity=i["severity"],
                )
                for i in result.get("issues", [])
            ]

            return ml_service_pb2.OutputScanResponse(
                safe=result["safe"],
                sanitized_output=result.get("sanitized_output", ""),
                issues=issues,
                latency_ms=latency_ms,
            )

        except Exception as e:
            logger.error(f"Error scanning output: {e}")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details(f"Output scan failed: {str(e)}")
            return ml_service_pb2.OutputScanResponse()

    def AdvancedScan(self, request, context):
        start_time = time.time()

        scan_mode = request.scan_mode

        if scan_mode in (0, 2) and not request.prompt:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Prompt is required for PROMPT_ONLY or BOTH scan modes")
            return ml_service_pb2.AdvancedScanResponse()

        if scan_mode in (1, 2) and not request.output:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Output is required for OUTPUT_ONLY or BOTH scan modes")
            return ml_service_pb2.AdvancedScanResponse()

        if request.prompt and len(request.prompt) > 64 * 1024:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Prompt exceeds maximum length of 64KB")
            return ml_service_pb2.AdvancedScanResponse()

        if request.output and len(request.output) > 64 * 1024:
            context.set_code(grpc.StatusCode.INVALID_ARGUMENT)
            context.set_details("Output exceeds maximum length of 64KB")
            return ml_service_pb2.AdvancedScanResponse()

        try:
            # Convert proto scanner configs to dicts
            input_scanner_configs = None
            if request.input_scanners:
                input_scanner_configs = {}
                for name, cfg in request.input_scanners.items():
                    input_scanner_configs[name] = {
                        "enabled": cfg.enabled,
                        "threshold": cfg.threshold if cfg.threshold > 0 else 0.5,
                        "settings": _parse_settings(cfg.settings_json),
                    }

            output_scanner_configs = None
            if request.output_scanners:
                output_scanner_configs = {}
                for name, cfg in request.output_scanners.items():
                    output_scanner_configs[name] = {
                        "enabled": cfg.enabled,
                        "threshold": cfg.threshold if cfg.threshold > 0 else 0.5,
                        "settings": _parse_settings(cfg.settings_json),
                    }

            # Execute advanced scan
            result = self.llm_guard.advanced_scan(
                prompt=request.prompt,
                output=request.output,
                scan_mode=scan_mode,
                input_scanner_configs=input_scanner_configs,
                output_scanner_configs=output_scanner_configs,
                sanitize=request.sanitize,
                fail_fast=request.fail_fast,
            )

            latency_ms = int((time.time() - start_time) * 1000)

            # Build proto input results
            input_results = [
                ml_service_pb2.ScannerResult(
                    scanner_name=r["scanner_name"],
                    is_valid=r["is_valid"],
                    score=r["score"],
                    description=r.get("description", ""),
                    severity=r.get("severity", "low"),
                    scanner_latency_ms=r.get("scanner_latency_ms", 0),
                )
                for r in result.get("input_results", [])
            ]

            # Build proto output results
            output_results = [
                ml_service_pb2.ScannerResult(
                    scanner_name=r["scanner_name"],
                    is_valid=r["is_valid"],
                    score=r["score"],
                    description=r.get("description", ""),
                    severity=r.get("severity", "low"),
                    scanner_latency_ms=r.get("scanner_latency_ms", 0),
                )
                for r in result.get("output_results", [])
            ]

            return ml_service_pb2.AdvancedScanResponse(
                safe=result["safe"],
                sanitized_prompt=result.get("sanitized_prompt", ""),
                sanitized_output=result.get("sanitized_output", ""),
                risk_score=result.get("risk_score", 0.0),
                input_results=input_results,
                output_results=output_results,
                latency_ms=latency_ms,
                scan_mode=scan_mode,
                input_scanners_run=result.get("input_scanners_run", 0),
                output_scanners_run=result.get("output_scanners_run", 0),
            )

        except Exception as e:
            logger.error(f"Error in AdvancedScan: {e}")
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details(f"Advanced scan failed: {str(e)}")
            return ml_service_pb2.AdvancedScanResponse()

def serve():
    """Start the gRPC server"""
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=10),
        options=[
            ("grpc.max_send_message_length", 50 * 1024 * 1024),
            ("grpc.max_receive_message_length", 50 * 1024 * 1024),
            ("grpc.keepalive_time_ms", 30000),
            ("grpc.keepalive_timeout_ms", 10000),
            ("grpc.keepalive_permit_without_calls", 1),
        ],
    )

    ml_service_pb2_grpc.add_MlServiceServicer_to_server(MlServiceServicer(), server)

    port = 50051
    server.add_insecure_port(f"[::]:{port}")
    server.start()

    logger.info(f"ML Sidecar gRPC server started on port {port}")

    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        logger.info("Shutting down server...")
        server.stop(grace=5)

if __name__ == "__main__":
    serve()
