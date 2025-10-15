# explorer/middleware.py
import logging
from django.http import JsonResponse
from django.core.cache import cache

logger = logging.getLogger('explorer')

class SecurityHeadersMiddleware:
    """Add security headers to all responses"""
    
    def __init__(self, get_response):
        self.get_response = get_response
    
    def __call__(self, request):
        response = self.get_response(request)
        
        # Add security headers
        response['X-Content-Type-Options'] = 'nosniff'
        response['X-Frame-Options'] = 'DENY'
        response['X-XSS-Protection'] = '1; mode=block'
        response['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
        
        return response

class RequestLoggingMiddleware:
    """Log suspicious requests"""
    
    SUSPICIOUS_PATTERNS = [
        '../', '..\\', '%2e%2e', '%252e',  # Path traversal
        '<script', 'javascript:', 'onerror=',  # XSS attempts
        'union select', 'drop table',  # SQL injection
        '/etc/passwd', '/windows/system32',  # System file access
        'cmd.exe', 'powershell',  # Command execution
    ]
    
    def __init__(self, get_response):
        self.get_response = get_response
    
    def __call__(self, request):
        # Check for suspicious patterns in URL and body
        suspicious = False
        request_data = request.path + str(request.GET)
        
        if request.method == 'POST' and request.body:
            try:
                request_data += request.body.decode('utf-8', errors='ignore')
            except:
                pass
        
        for pattern in self.SUSPICIOUS_PATTERNS:
            if pattern.lower() in request_data.lower():
                suspicious = True
                logger.warning(
                    f'Suspicious request detected: {request.method} {request.path} '
                    f'from {self.get_client_ip(request)} - Pattern: {pattern}'
                )
                break
        
        if suspicious:
            # Block suspicious requests
            return JsonResponse(
                {'error': 'Request blocked for security reasons'},
                status=403
            )
        
        response = self.get_response(request)
        return response
    
    @staticmethod
    def get_client_ip(request):
        """Get client IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip

class IPRateLimitMiddleware:
    """Rate limit by IP address"""
    
    def __init__(self, get_response):
        self.get_response = get_response
        self.rate_limit = 1000  # requests per hour per IP
        self.window = 3600  # 1 hour in seconds
    
    def __call__(self, request):
        # Skip rate limiting for static files
        if request.path.startswith('/static/'):
            return self.get_response(request)
        
        ip = self.get_client_ip(request)
        cache_key = f'ip_rate_limit_{ip}'
        
        request_count = cache.get(cache_key, 0)
        
        if request_count >= self.rate_limit:
            logger.warning(f'IP rate limit exceeded: {ip}')
            return JsonResponse(
                {'error': 'Too many requests. Please try again later.'},
                status=429
            )
        
        cache.set(cache_key, request_count + 1, self.window)
        response = self.get_response(request)
        return response
    
    @staticmethod
    def get_client_ip(request):
        """Get client IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR', '')
        return ip
