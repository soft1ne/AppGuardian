<?php

declare(strict_types=1);

namespace App\Support;

use App\Infrastructure\Crypto\Redactor;
use Illuminate\Database\QueryException;
use Monolog\LogRecord;
use Monolog\Processor\ProcessorInterface;
use PDOException;
use Throwable;

/**
 * Dernière barrière avant les journaux. Le message d'une erreur SQL reprend la requête et ses valeurs : e-mails, empreintes de jetons,
 * contenu d'inventaire. Seuls la classe, le code et l'emplacement sont gardés ; les autres messages sont expurgés.
 */
final class ScrubLogs implements ProcessorInterface
{
    public function __invoke(LogRecord $record): LogRecord
    {
        $exception = $record->context['exception'] ?? null;
        $context = $record->context;
        $message = $record->message;
        if ($exception instanceof Throwable) {
            $context['exception'] = self::describe($exception);
            if (self::isSql($exception)) {
                $message = 'Erreur SQL '.$exception->getCode();
            }
        }
        array_walk_recursive($context, function (mixed &$value): void {
            $value = match (true) {
                $value instanceof Throwable => self::describe($value),
                is_string($value) => Redactor::clean($value, 2000),
                default => $value,
            };
        });

        return $record->with(message: Redactor::clean($message, 2000), context: $context);
    }

    /** @return array<string, mixed> */
    private static function describe(Throwable $e): array
    {
        return array_filter([
            'class' => $e::class, 'code' => (string) $e->getCode(), 'at' => basename($e->getFile()).':'.$e->getLine(),
            'message' => self::isSql($e) ? null : Redactor::clean($e->getMessage()),
            'previous' => $e->getPrevious() === null ? null : self::describe($e->getPrevious()),
        ], fn ($v) => $v !== null);
    }

    private static function isSql(Throwable $e): bool
    {
        return $e instanceof QueryException || $e instanceof PDOException;
    }
}
