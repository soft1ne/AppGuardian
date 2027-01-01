<?php

// Les artefacts passent par App\Infrastructure\Storage, jamais par un disque public.
return ['default' => 'local', 'disks' => ['local' => ['driver' => 'local', 'root' => storage_path('app/private'), 'serve' => false, 'throw' => true]], 'links' => []];
