'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import axios from 'axios';
import toast from 'react-hot-toast';
import { Card, CardHeader, CardContent } from '@/components/ui/card/card';
import { Input } from '@/components/ui/input/input';
import { Button } from '@/components/ui/button/button';
import { api, TOKEN_STORAGE_KEY } from '@/lib/api/client';

const loginSchema = z.object({
  email: z.string().trim().email('Неверный email'),
  password: z.string().min(12, 'Минимум 12 символов'),
});

type LoginFormData = z.infer<typeof loginSchema>;

export function LoginForm() {
  const router = useRouter();
  const [isLoading, setIsLoading] = useState(false);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginFormData>({
    resolver: zodResolver(loginSchema),
  });

  const onSubmit = async (data: LoginFormData) => {
    setIsLoading(true);
    try {
      const response = await api.auth.login(data.email, data.password);
      const token = response.token ?? response.access_token;
      if (!token) {
        toast.error('Сервер не вернул токен авторизации');
        return;
      }
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
      toast.success('Вход выполнен');
      router.replace('/dashboard');
    } catch (error) {
      const message =
        axios.isAxiosError(error) && typeof error.response?.data?.message === 'string'
          ? error.response.data.message
          : 'Не удалось войти. Проверьте email и пароль.';
      toast.error(message);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <Card className="w-full max-w-md">
      <CardHeader>
        <h1 className="text-2xl font-bold text-center">Вход в Jarvis</h1>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4" noValidate>
          <div>
            <Input
              type="email"
              placeholder="Email"
              autoComplete="email"
              maxLength={254}
              {...register('email')}
            />
            {errors.email && (
              <p className="text-sm text-danger-500 mt-1">{errors.email.message}</p>
            )}
          </div>

          <div>
            <Input
              type="password"
              placeholder="Пароль"
              autoComplete="current-password"
              maxLength={1024}
              {...register('password')}
            />
            {errors.password && (
              <p className="text-sm text-danger-500 mt-1">{errors.password.message}</p>
            )}
          </div>

          <Button type="submit" className="w-full" disabled={isLoading}>
            {isLoading ? 'Вход...' : 'Войти'}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
