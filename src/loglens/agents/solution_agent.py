import re

from loglens.agents.ai_diagnostic import (
    is_external_ai_enabled
)

from loglens.agents.ai_solution import (
    generate_ai_solution
)


class SolutionAgent:

    # ==========================================
    # EXTRACT MISSING PYTHON MODULE
    # ==========================================

    def extract_missing_module(self, message):

        match = re.search(
            r"No module named\s+['\"]?"
            r"([A-Za-z_][A-Za-z0-9_.]*)",
            str(message),
            re.IGNORECASE
        )

        if match:
            return match.group(1)

        return None

    # ==========================================
    # BUILD LOCAL SOLUTION
    # ==========================================

    def generate_local_solution(
        self,
        detection,
        diagnosis
    ):

        technical = detection.get(
            "technical_error", {}
        )

        exception_type = technical.get(
            "exception_type"
        )

        error_code = technical.get(
            "error_code"
        )

        message = technical.get(
            "message"
        ) or ""

        diagnostic_steps = []

        recommended_fixes = []

        commands = []

        verification_steps = []

        precautions = [
            "Review all recommendations before applying them.",
            "Confirm the affected application environment.",
            "Obtain authorization before modifying production systems."
        ]

        # ==========================================
        # MISSING PYTHON DEPENDENCY
        # ==========================================

        if exception_type == "ModuleNotFoundError":

            module = self.extract_missing_module(
                message
            )

            summary = "Resolve the Python module import failure."

            diagnostic_steps = [
                "Identify the Python interpreter used by the service.",
                "Confirm that the correct virtual environment is active.",
                "Inspect the project's dependency configuration."
            ]

            commands = [
                {
                    "command": "python --version",
                    "purpose": "Check the Python version.",
                    "type": "DIAGNOSTIC"
                },
                {
                    "command": (
                        'python -c "import sys; '
                        'print(sys.executable)"'
                    ),
                    "purpose": "Identify the active Python interpreter.",
                    "type": "DIAGNOSTIC"
                },
                {
                    "command": "python -m pip list",
                    "purpose": "Inspect installed dependencies.",
                    "type": "DIAGNOSTIC"
                }
            ]

            if module:

                recommended_fixes = [
                    (
                        f"Confirm the correct distribution "
                        f"providing module '{module}'."
                    ),
                    (
                        "Install the approved dependency "
                        "version if it is missing."
                    ),
                    (
                        "Update the dependency configuration "
                        "if the required package is absent."
                    ),
                    (
                        "Correct the interpreter or import "
                        "path if the dependency is already installed."
                    )
                ]

                verification_steps = [
                    f"Confirm that '{module}' imports successfully.",
                    "Repeat the previously failing application operation.",
                    "Monitor for repeated ModuleNotFoundError events."
                ]

                # Only use verified package mappings.
                # An import name is not always a package name.

                known_packages = {
                    "pandas": "pandas",
                    "numpy": "numpy"
                }

                package = known_packages.get(module)

                if package:

                    commands.append({
                        "command": (
                            f"python -m pip show {package}"
                        ),
                        "purpose": "Check dependency installation.",
                        "type": "DIAGNOSTIC"
                    })

                    commands.append({
                        "command": (
                            f'python -c "import {module}; '
                            f'print({module}.__version__)"'
                        ),
                        "purpose": "Verify the dependency import.",
                        "type": "VERIFICATION"
                    })

            else:

                recommended_fixes = [
                    "Retrieve the complete import error.",
                    "Identify the missing dependency before installing packages."
                ]

                verification_steps = [
                    "Repeat the failing import after correction."
                ]

            precautions.append(
                "Do not install an arbitrary package solely "
                "because its name appears in an error log."
            )

        # ==========================================
        # TYPE ERROR
        # ==========================================

        elif exception_type == "TypeError":

            summary = "Investigate the incompatible value or operation."

            diagnostic_steps = [
                "Retrieve the complete stack trace.",
                "Identify the affected programming language.",
                "Locate the failing function or expression.",
                "Inspect the expected and actual argument types."
            ]

            recommended_fixes = [
                "Correct incompatible argument types.",
                "Validate incoming values before processing.",
                "Handle missing or null values where appropriate."
            ]

            verification_steps = [
                "Repeat the failing operation with the original input.",
                "Test valid, invalid and missing input values.",
                "Confirm that the TypeError no longer occurs."
            ]

            precautions.append(
                "Do not change application code before "
                "identifying the failing expression."
            )

        # ==========================================
        # CONNECTION REFUSED
        # ==========================================

        elif error_code == "ECONNREFUSED":

            summary = "Investigate the refused network connection."

            diagnostic_steps = [
                "Identify the configured destination host and port.",
                "Check whether the destination service is running.",
                "Check whether the expected port is listening.",
                "Review applicable network access rules."
            ]

            recommended_fixes = [
                "Correct an invalid connection configuration.",
                "Restore the destination service if it has stopped.",
                "Review approved firewall rules if access is rejected."
            ]

            verification_steps = [
                "Verify connectivity to the expected destination.",
                "Repeat the failed application request.",
                "Monitor for repeated connection failures."
            ]

            precautions.append(
                "Do not disable firewalls or expose "
                "additional ports without authorization."
            )

        # ==========================================
        # STORAGE ALLOCATION FAILURE
        # ==========================================

        elif error_code == "ENOSPC":

            summary = "Investigate insufficient storage resources."

            diagnostic_steps = [
                "Identify the affected filesystem or storage volume.",
                "Check available storage capacity.",
                "Inspect filesystem allocation limits.",
                "Identify unusually large files or log growth."
            ]

            recommended_fixes = [
                "Apply the approved log retention policy.",
                "Archive unnecessary files after review.",
                "Increase storage capacity if required."
            ]

            verification_steps = [
                "Confirm sufficient storage is available.",
                "Repeat the previously failing write operation.",
                "Monitor for further ENOSPC errors."
            ]

            precautions.append(
                "Do not delete application files, databases "
                "or logs without approval and suitable backups."
            )

        # ==========================================
        # UNKNOWN TECHNICAL ERROR
        # ==========================================

        else:

            summary = (
                "Further investigation is required before "
                "a specific fix can be recommended."
            )

            diagnostic_steps = diagnosis.get(
                "diagnosis", {}
            ).get(
                "investigation_required", []
            )

            recommended_fixes = [
                "Collect additional technical evidence.",
                "Identify the root cause before modifying the system."
            ]

            verification_steps = [
                "Reproduce the original failure.",
                "Validate the correction in a controlled environment."
            ]

        return {
            "summary": summary,
            "diagnostic_steps": diagnostic_steps,
            "recommended_fixes": recommended_fixes,
            "commands": commands,
            "verification_steps": verification_steps,
            "precautions": precautions,
            "requires_human_approval": True,
            "solution_verified": False
        }

    # ==========================================
    # EXECUTE SOLUTION AGENT
    # ==========================================

    def run(self, detection, diagnosis):

        if (
            detection.get("status") != "SUCCESS"
            or diagnosis.get("status") != "SUCCESS"
        ):

            return {
                "agent": "SolutionAgent",
                "status": "SKIPPED",
                "message": (
                    "Valid detection and diagnosis "
                    "results are required."
                )
            }

        if detection.get("incident_id") != diagnosis.get(
            "incident_id"
        ):

            return {
                "agent": "SolutionAgent",
                "status": "SKIPPED",
                "message": "Incident identities do not match."
            }

        solution = None

        solution_mode = "LOCAL"

        fallback_reason = None

        # ==========================================
        # ATTEMPT AI SOLUTION GENERATION
        # ==========================================

        if is_external_ai_enabled():

            solution = generate_ai_solution(
                detection,
                diagnosis
            )

            if solution is not None:

                solution_mode = "AI"

            else:

                fallback_reason = (
                    "AI solution unavailable"
                )

        else:

            fallback_reason = (
                "External AI processing disabled"
            )

        # ==========================================
        # AUTOMATIC LOCAL FALLBACK
        # ==========================================

        if solution is None:

            solution = self.generate_local_solution(
                detection,
                diagnosis
            )

        # Enforce human approval regardless of mode.

        solution["requires_human_approval"] = True

        solution["solution_verified"] = False

        return {
            "agent": "SolutionAgent",

            "status": "SUCCESS",

            "solution_mode": solution_mode,

            "fallback_reason": fallback_reason,

            "incident_id": detection.get(
                "incident_id"
            ),

            "affected_service": detection.get(
                "affected_service"
            ),

            "severity": detection.get(
                "severity"
            ),

            "solution": solution
        }