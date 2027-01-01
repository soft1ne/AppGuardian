<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Identity\Directory;
use App\Domain\Identity\User;
use App\Support\Problem;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;

final class AuthController
{
    public function __construct(private readonly Directory $directory) {}

    public function csrf(): Response
    {
        return new Response(status: 204);
    }

    public function login(Request $request): JsonResponse
    {
        $body = $request->attributes->get('contract.body');
        $email = User::normalizeEmail($body->email);
        // Limitation par compte+adresse et par adresse. Redis indisponible : 503, la connexion reste fermée.
        $limits = ['login:'.hash('sha256', $email.'|'.$request->ip()) => 5, 'login-ip:'.$request->ip() => 30];
        foreach ($limits as $key => $max) {
            if (RateLimiter::tooManyAttempts($key, $max)) {
                throw new Problem(429, 'RATE_LIMITED', 'Trop de tentatives de connexion', retryAfter: max(1, RateLimiter::availableIn($key)));
            }
            RateLimiter::hit($key, 60);
        }
        // Auth::attempt égalise la durée entre compte inconnu et mot de passe faux.
        if (! Auth::attempt(['email' => $email, 'password' => $body->password, 'status' => 'active'])) {
            Log::notice('login_failed', ['ip' => $request->ip()]);
            throw new Problem(401, 'INVALID_CREDENTIALS', 'Identifiants invalides');
        }
        $request->session()->regenerate();
        RateLimiter::clear(array_key_first($limits));
        $user = $this->user($request);
        $user->forceFill(['last_login_at' => now()])->save();
        Log::info('login_succeeded', ['user_id' => $user->id]);

        return $this->identity($user);
    }

    public function logout(Request $request): Response
    {
        Auth::guard('web')->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return new Response(status: 204);
    }

    public function me(Request $request): JsonResponse
    {
        return $this->identity($this->user($request));
    }

    public function organizations(Request $request): JsonResponse
    {
        return new JsonResponse(['data' => $this->directory->organizationsOf($this->user($request))]);
    }

    private function identity(User $user): JsonResponse
    {
        return new JsonResponse(['data' => [
            'user' => ['id' => $user->id, 'email' => $user->email],
            'organizations' => $this->directory->organizationsOf($user),
        ]]);
    }

    private function user(Request $request): User
    {
        $user = $request->user();

        return $user instanceof User ? $user : throw new Problem(401, 'UNAUTHENTICATED', 'Authentification requise');
    }
}
