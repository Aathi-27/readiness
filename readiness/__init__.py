"""Readiness: a deployment gate that knows nothing about the application it judges.

Everything application-specific arrives in a config file the application owns:
the deployment to verify, how that deployment reports which revision it is running,
the command that holds the application's own obligations, and the signed policy that
makes those obligations binding.

The framework contributes only the parts that are the same for every application:
reading the config, verifying the signature and the approver, binding the verdict to
a revision, running the obligation command, and returning a verdict a CI system can act on.
"""

__version__ = "0.1.0"
