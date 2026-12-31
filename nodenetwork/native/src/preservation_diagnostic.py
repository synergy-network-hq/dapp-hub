"""Static public classification only; preserves the original process rejection."""
def preservation_process_guard(guard,root,**kwargs):
    try:return guard(root,**kwargs)
    except Exception as exc:
        phase='process_unknown';label='process inventory validation'
        if isinstance(exc,PermissionError):phase,label='process_permission','process inventory permission check'
        elif isinstance(exc,(FileNotFoundError,ProcessLookupError)):phase,label='process_race','process inventory changed during observation'
        else:
            trace=exc.__traceback__
            while trace:
                if trace.tb_frame.f_code is guard.__code__:
                    values=trace.tb_frame.f_locals;process=values.get('process');image=values.get('native_image');args=values.get('arguments',[])
                    if process is not None and process.name==str(kwargs.get('vpn_pid')):phase,label='process_vpn','attributed VPN process mismatch'
                    elif image==str(root/'bin/synergy-node'):phase,label='process_node','remaining validator executable'
                    elif image==str(root/'tmp/controller/controller.py') or str(root/'tmp/controller/controller.py') in args:phase,label='process_controller','remaining controller executable or argument'
                    elif isinstance(image,str) and image.startswith(str(root)+'/'):phase,label='process_owned','other node-owned executable'
                    elif any(isinstance(a,str) and a.startswith(str(root)+'/') for a in args):phase,label='process_argument','other process referencing a node-owned path'
                trace=trace.tb_next
        UPDATE_PHASES[phase]=label
        update_phase(phase)
        raise
