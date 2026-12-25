<?php
declare(strict_types=1);

/**
 * CPU load is reported as a 1-minute load average relative to core count,
 * not a true instantaneous CPU% (which needs sampling two /proc/stat
 * snapshots a short interval apart) — this is deliberately labeled "load",
 * not "usage", in the UI so it isn't read as more precise than it is.
 */
function cpu_core_count(): int {
    $info = @file_get_contents('/proc/cpuinfo');
    if ($info === false) return 1;
    return max(1, substr_count($info, "\nprocessor"));
}

function get_system_status(): array {
    $load = sys_getloadavg();
    if ($load === false) $load = [0.0, 0.0, 0.0];
    $cores = cpu_core_count();
    $cpuPct = min(100.0, ($load[0] / $cores) * 100);

    $memTotal = 0; $memAvail = 0;
    $meminfo = @file('/proc/meminfo');
    if ($meminfo) {
        foreach ($meminfo as $line) {
            if (preg_match('/^MemTotal:\s+(\d+)/', $line, $m)) $memTotal = (int)$m[1];
            if (preg_match('/^MemAvailable:\s+(\d+)/', $line, $m)) $memAvail = (int)$m[1];
        }
    }
    $memUsed = max(0, $memTotal - $memAvail);
    $memPct = $memTotal > 0 ? round($memUsed / $memTotal * 100, 1) : null;

    return [
        'load'          => $load,
        'cores'         => $cores,
        'cpu_pct'       => round($cpuPct, 1),
        'mem_total_mb'  => round($memTotal / 1024, 1),
        'mem_used_mb'   => round($memUsed / 1024, 1),
        'mem_pct'       => $memPct,
        'gpus'          => get_gpu_status(),
    ];
}

/**
 * Queries nvidia-smi via proc_open's array form (no shell), same pattern as
 * every hashcat invocation elsewhere in this app. Returns [] gracefully if
 * nvidia-smi isn't installed or there's no NVIDIA GPU.
 */
function get_gpu_status(): array {
    $descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $cmd = ['nvidia-smi', '--query-gpu=name,utilization.gpu,temperature.gpu,memory.used,memory.total', '--format=csv,noheader,nounits'];
    $proc = @proc_open($cmd, $descriptors, $pipes);
    if (!is_resource($proc)) return [];

    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]); fclose($pipes[1]);
    stream_get_contents($pipes[2]); fclose($pipes[2]); // discard stderr
    $exitCode = proc_close($proc);
    if ($exitCode !== 0) return [];

    $gpus = [];
    foreach (explode("\n", trim($out)) as $line) {
        if ($line === '') continue;
        $parts = array_map('trim', explode(',', $line));
        if (count($parts) !== 5) continue;
        $gpus[] = [
            'name'      => $parts[0],
            'util'      => (float)$parts[1],
            'temp'      => (float)$parts[2],
            'mem_used'  => (float)$parts[3],
            'mem_total' => (float)$parts[4],
        ];
    }
    return $gpus;
}
