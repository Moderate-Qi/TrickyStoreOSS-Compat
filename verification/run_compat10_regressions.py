from pathlib import Path
import subprocess, sys

BASE = Path(__file__).resolve().parent
steps = [
    ['luna_certificate_contract.py', 'compat10'],
    ['auth_route_probe.py', 'compat10'],
    ['import_parent_probe.py', 'compat10'],
    ['tee80_delta_probe.py', 'compat10'],
    ['generation_coverage_probe.py', 'compat10', 'expanded'],
    ['operation_lifecycle_probe.py', 'compat10'],
    ['operation_parameter_probe.py', 'compat10'],
    ['run_jvm_probes_compat10.py'],
    ['test_persistence_compat10.py'],
    ['app_namespace_probe.py', 'compat10'],
    ['operation_metadata_probe.py', 'compat10'],
    ['operation_slots_probe.py', 'compat10'],
    ['trustattestor_inventory_probe_compat10.py'],
    ['trustattestor_environment_probe_compat10.py'],
]
with (BASE/'compat10-regression-run.log').open('w', encoding='utf-8') as log:
    for step in steps:
        name = ' '.join(step)
        print('RUN '+name, flush=True)
        r = subprocess.run([sys.executable, BASE/step[0], *step[1:]], capture_output=True, timeout=180)
        output = r.stdout.decode('utf-8') + r.stderr.decode('utf-8')
        log.write('RUN '+name+'\n'+output+'\n'); log.flush()
        print('EXIT '+str(r.returncode)+' '+name, flush=True)
        if r.returncode:
            print(output[-14000:])
            sys.exit(r.returncode)
print('REGRESSION_STEPS=14 PASS', flush=True)
