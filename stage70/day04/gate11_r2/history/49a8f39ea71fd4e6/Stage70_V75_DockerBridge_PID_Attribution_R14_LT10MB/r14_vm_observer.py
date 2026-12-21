"""R14 bounded passive bridge-return telemetry. Embedded in a verified temporary VM source.

No new subprocesses, scans, Docker calls, cgroup reads, or network activity.
Never collect raw stderr, HTTP content, URLs, credentials or command arguments.
Telemetry is not causal proof. Underlying Blocked errors are unchanged.
"""
_R14_BRIDGE_EVENTS = []
_R14_SAFE_REASON = ('RESOURCE_TEMPORARILY_UNAVAILABLE', 'OCI_EXEC_FAILURE',
                    'PERMISSION_DENIED', 'CONTAINER_NOT_RUNNING',
                    'CONTAINER_MISSING', 'DOCKER_DAEMON_UNAVAILABLE', 'OTHER_UNVERIFIED')

def r14_stderr_class(stderr):
    if not isinstance(stderr, bytes):return 'OTHER_UNVERIFIED'
    # No raw stderr or any substring derived from stderr is persisted.
    raw=stderr[:16384].decode('utf-8','replace').lower()
    if 'resource temporarily unavailable' in raw or 'fork' in raw and 'retry' in raw:
        return 'RESOURCE_TEMPORARILY_UNAVAILABLE'
    if 'oci runtime exec failed' in raw or 'procready not received' in raw or 'exec failed' in raw:
        return 'OCI_EXEC_FAILURE'
    if 'permission denied' in raw or 'operation not permitted' in raw:
        return 'PERMISSION_DENIED'
    if 'not running' in raw or 'container is stopped' in raw:
        return 'CONTAINER_NOT_RUNNING'
    if 'no such container' in raw:
        return 'CONTAINER_MISSING'
    if 'cannot connect to the docker daemon' in raw:
        return 'DOCKER_DAEMON_UNAVAILABLE'
    return 'OTHER_UNVERIFIED'

def r14_bridge_capture(payload, exit_code, stderr):
    """Record only enum reasons/known operation + last already-sampled PID snapshot."""
    try:
        if len(_R14_BRIDGE_EVENTS)>=16:return
        if not isinstance(payload,dict) or payload.get('kind')!='api':return
        parts=(payload.get('component'),payload.get('category'),payload.get('name'))
        if any(not isinstance(p,str) or len(p)>48 or not p.replace('_','').isalnum() for p in parts):
            operation='UNVERIFIED'
        else:operation='.'.join(parts)
        probe=globals().get('_R11_ACTIVE_PROBE')
        last=probe.samples[-1] if probe is not None and getattr(probe,'samples',None) else None
        valid=(last is not None and all(type(last.get(k)) is int and last[k]>=0 for k in
               ('pids_current','pids_max','pids_peak','pids_events_max','monotonic_ms')))
        sample=({k:last[k] for k in ('pids_current','pids_max','pids_peak','pids_events_max','monotonic_ms')}
                if valid else None)
        proc=globals().get('_R13_ACTIVE_PROBE')
        proc_last=proc.samples[-1] if proc is not None and getattr(proc,'samples',None) else None
        pcounts=({k:proc_last.get(k) for k in ('firefox_count','geckodriver_count','monotonic_ms')}
                 if proc_last is not None else None)
        _R14_BRIDGE_EVENTS.append({'operation':operation,
            'returncode':exit_code if type(exit_code) is int else None,
            'stderr_reason_enum':r14_stderr_class(stderr),
            'phase':getattr(probe,'phase','UNVERIFIED') if probe is not None else 'UNVERIFIED',
            'last_existing_pid_sample':sample,'last_existing_browser_counts':pcounts,
            'attribution':'TEMPORAL_ONLY_NOT_CAUSAL_PROOF'})
    except (ValueError,TypeError,AttributeError,IndexError,KeyError):
        _R14_BRIDGE_EVENTS.append({'operation':'UNVERIFIED','status':'COLLECTION_ERROR',
                                   'attribution':'UNVERIFIED'})

def r14_bridge_report():
    return {'schema':'stage70-r14-docker-exec-bridge-observer-v1',
            'status':'OBSERVATIONS_NOT_CAUSAL_PROOF' if _R14_BRIDGE_EVENTS else 'NO_EXIT_OBSERVED',
            'collection':'EXISTING_DOCKER_EXEC_RETURN_ONLY_NO_ADDITIONAL_CALLS',
            'events':list(_R14_BRIDGE_EVENTS),'event_count':len(_R14_BRIDGE_EVENTS),
            'pid_causality':'NOT_PROVEN','production':'BLOCKED/NO-GO'}
