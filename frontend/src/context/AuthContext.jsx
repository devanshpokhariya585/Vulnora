import { createContext, useContext, useEffect, useState } from 'react';
import api from '../services/api';

const AuthContext = createContext(null);

function readStoredUser() {
  try {
    const token = localStorage.getItem('vulnora_token');
    const saved = localStorage.getItem('vulnora_user');
    if (!token || !saved) return null;
    const parsed = JSON.parse(saved);
    return parsed && typeof parsed === 'object' && parsed.id ? parsed : null;
  } catch {
    localStorage.removeItem('vulnora_token');
    localStorage.removeItem('vulnora_user');
    return null;
  }
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(readStoredUser);

  // Verify stored session token against /api/auth/me on initial mount
  useEffect(() => {
    const token = localStorage.getItem('vulnora_token');
    if (!token) return;
    let active = true;
    api
      .get('/api/auth/me')
      .then((res) => {
        if (!active) return;
        localStorage.setItem('vulnora_user', JSON.stringify(res.data));
        setUser(res.data);
      })
      .catch(() => {
        if (!active) return;
        localStorage.removeItem('vulnora_token');
        localStorage.removeItem('vulnora_user');
        setUser(null);
      });
    return () => {
      active = false;
    };
  }, []);

  const login = async (email, password) => {
    const { data } = await api.post('/api/auth/login', { email, password });
    localStorage.setItem('vulnora_token', data.access_token);
    localStorage.setItem('vulnora_user', JSON.stringify(data.user));
    setUser(data.user);
    return data.user;
  };

  const register = async (name, email, password) => {
    const { data } = await api.post('/api/auth/register', { name, email, password });
    localStorage.setItem('vulnora_token', data.access_token);
    localStorage.setItem('vulnora_user', JSON.stringify(data.user));
    setUser(data.user);
    return data.user;
  };

  const logout = () => {
    localStorage.removeItem('vulnora_token');
    localStorage.removeItem('vulnora_user');
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
