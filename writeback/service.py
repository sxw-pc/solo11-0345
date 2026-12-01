from . import admission, delivery, erasure, proof

HANDLERS = {
    "configure": admission.configure, "write": admission.write,
    "dispatch": delivery.issue, "receipt": delivery.receipt, "rotate": delivery.rotate,
    "capture": proof.capture, "settle": proof.settle, "grant": proof.grant,
    "revoke": proof.revoke, "read": proof.inspect_range,
    "erase-grant": erasure.issue_erase_grant, "erase": erasure.erase,
}
