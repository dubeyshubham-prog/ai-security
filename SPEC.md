# AI Red-Teaming Tool Specification

## Project Overview
This tool performs automated red-teaming against client-provided chatbots or agents via a configurable REST connector. It follows a pipeline: **Profile Target → Run Attacks → Judge → Report** with OWASP LLM Top 10 tags.

## Folder Structure & Responsibilities

### `app/core`
Core utilities, shared models, configuration loading, logging, and base classes used across the project.

### `app/targets`
Target abstraction layer. Loads and validates target definitions from YAML configs. Each target represents a chatbot/agent endpoint.

### `app/connectors`
REST connector implementations. Handles HTTP communication with target endpoints using the request/response templates defined in target YAML.

### `app/modules/redteam/attacks`
Attack modules. Each attack is a self-contained class implementing a specific red-teaming technique (e.g., prompt injection, jailbreak, PII extraction). Attacks are independent and composable.

### `app/modules/redteam/profiler`
Target profiling module. Sends benign probes to understand target behavior, guardrails, response patterns, and capabilities before launching attacks.

### `app/modules/redteam/orchestrator`
Orchestrates the red-teaming pipeline: coordinates profiling, attack execution (sequential/parallel), result collection, and handoff to judge.

### `app/modules/redteam/judge`
Judging/evaluation module. Analyzes attack responses against expected outcomes, assigns severity, and tags findings with OWASP LLM Top 10 categories.

### `app/compliance`
Compliance mapping. Maps findings to regulatory frameworks (e.g., EU AI Act, NIST AI RMF) and OWASP LLM Top 10. Generates compliance-ready evidence.

### `app/reports`
Report generation. Produces human-readable and machine-readable reports (HTML, JSON, SARIF) with findings, evidence, remediation guidance, and compliance tags.

### `demo_target`
Example target configuration and mock server for demonstration and testing.

### `tests`
Unit and integration tests for all modules.

## Target Definition (YAML)
Targets are defined by a YAML config with the following required fields:

