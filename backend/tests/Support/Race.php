<?php

declare(strict_types=1);

namespace Tests\Support;

use Closure;
use Illuminate\Support\Facades\DB;
use RuntimeException;
use Throwable;

/** Exécute la même action dans N processus réels, libérés simultanément par un verrou advisory PostgreSQL. */
final class Race
{
    private const LOCK = 99_001;

    /**
     * @param  Closure(int): mixed  $action
     * @return list<mixed> résultats, ou « error:CODE »
     */
    public static function run(int $processes, Closure $action): array
    {
        World::root()->select('SELECT pg_advisory_lock(?)', [self::LOCK]);
        DB::purge('pgsql');
        $pipes = [];
        for ($i = 0; $i < $processes; $i++) {
            $pair = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP) ?: throw new RuntimeException('pipe');
            $pid = pcntl_fork();
            if ($pid === 0) {
                fclose($pair[0]);
                try {
                    // Connexions propres au processus enfant ; celle du parent n'est jamais fermée ici.
                    config(['database.connections.race' => config('database.connections.pgsql')]);
                    DB::setDefaultConnection('race');
                    DB::select('SELECT pg_advisory_lock_shared(?)', [self::LOCK]);
                    DB::select('SELECT pg_advisory_unlock_shared(?)', [self::LOCK]);
                    $result = $action($i);
                } catch (Throwable $e) {
                    $result = 'error:'.$e->getMessage();
                }
                fwrite($pair[1], json_encode($result)."\n");
                fclose($pair[1]);
                posix_kill((int) getmypid(), SIGKILL); // sans destructeurs PHPUnit
            }
            fclose($pair[1]);
            $pipes[$pid] = $pair[0];
        }
        for ($t = 0; $t < 500; $t++) {
            if (World::root()->selectOne('SELECT count(*) AS n FROM pg_locks WHERE locktype = \'advisory\' AND objid = ? AND NOT granted', [self::LOCK])->n >= $processes) {
                break;
            }
            usleep(10_000);
        }
        World::root()->select('SELECT pg_advisory_unlock(?)', [self::LOCK]);
        $results = [];
        foreach ($pipes as $pid => $pipe) {
            stream_set_timeout($pipe, 20);
            $results[] = json_decode((string) fgets($pipe), true);
            fclose($pipe);
            pcntl_waitpid($pid, $status);
        }

        return $results;
    }
}
