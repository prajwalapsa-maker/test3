# explorer/views.py
import os
import logging
import mimetypes
from pathlib import Path
from functools import wraps
from typing import Optional, Dict, List, Tuple

from django.shortcuts import render
from django.http import JsonResponse, FileResponse, HttpRequest
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.decorators.http import require_http_methods, require_GET
from django.conf import settings
from django.core.cache import cache
from django.utils.html import escape
import json

logger = logging.getLogger('explorer')

# Rate limiting decorator
def rate_limit(requests_per_hour: int = 100):
    def decorator(func):
        @wraps(func)
        def wrapper(request, *args, **kwargs):
            session_key = request.session.session_key
            if not session_key:
                request.session.create()
                session_key = request.session.session_key
            
            cache_key = f'rate_limit_{session_key}'
            request_count = cache.get(cache_key, 0)
            
            if request_count >= requests_per_hour:
                logger.warning(f'Rate limit exceeded for session {session_key}')
                return JsonResponse(
                    {'error': 'Rate limit exceeded. Please try again later.'},
                    status=429
                )
            
            cache.set(cache_key, request_count + 1, 3600)  # 1 hour
            return func(request, *args, **kwargs)
        return wrapper
    return decorator

# Security validation
class SecurityValidator:
    @staticmethod
    def validate_path(root_path: Path, target_path: Path) -> Tuple[bool, Optional[str]]:
        """Validate that target path is within root path and safe to access"""
        try:
            # Resolve to absolute paths
            root_resolved = root_path.resolve()
            target_resolved = target_path.resolve()
            
            # Check if target is within root
            if not str(target_resolved).startswith(str(root_resolved)):
                logger.warning(f'Path traversal attempt: {target_path}')
                return False, 'Access denied: Path outside root directory'
            
            # Check if path exists
            if not target_resolved.exists():
                return False, 'Path does not exist'
            
            # Check for symbolic links (potential security risk)
            if target_resolved.is_symlink():
                logger.warning(f'Symlink access attempt: {target_path}')
                return False, 'Access to symbolic links is not allowed'
            
            return True, None
        except (OSError, ValueError) as e:
            logger.error(f'Path validation error: {e}')
            return False, 'Invalid path'
    
    @staticmethod
    def validate_file_extension(file_path: Path) -> Tuple[bool, Optional[str]]:
        """Validate file extension is allowed"""
        ext = file_path.suffix.lower()
        allowed_extensions = set()
        
        for extensions in settings.FILE_EXPLORER_ALLOWED_EXTENSIONS.values():
            allowed_extensions.update(extensions)
        
        if ext not in allowed_extensions and ext:
            logger.warning(f'Blocked file extension: {ext}')
            return False, f'File type {ext} is not allowed'
        
        return True, None
    
    @staticmethod
    def validate_file_size(file_path: Path) -> Tuple[bool, Optional[str]]:
        """Validate file size is within limits"""
        try:
            size = file_path.stat().st_size
            max_size = settings.FILE_EXPLORER_MAX_FILE_SIZE
            
            if size > max_size:
                logger.warning(f'File too large: {file_path} ({size} bytes)')
                return False, f'File size exceeds maximum allowed ({max_size} bytes)'
            
            return True, None
        except OSError as e:
            logger.error(f'Error checking file size: {e}')
            return False, 'Error accessing file'
    
    @staticmethod
    def sanitize_path(path_str: str) -> str:
        """Sanitize path string to prevent injection attacks"""
        # Remove null bytes
        path_str = path_str.replace('\x00', '')
        # Remove potentially dangerous characters
        dangerous_chars = ['<', '>', '|', ';', '&', '$', '`']
        for char in dangerous_chars:
            path_str = path_str.replace(char, '')
        return path_str

# Helper functions
def get_root_folder(request: HttpRequest) -> Optional[Path]:
    """Get and validate root folder from session"""
    root_folder = request.session.get('root_folder')
    if not root_folder:
        return None
    
    root_path = Path(root_folder)
    if not root_path.exists() or not root_path.is_dir():
        logger.warning(f'Invalid root folder in session: {root_folder}')
        del request.session['root_folder']
        return None
    
    return root_path

def get_file_category(extension: str) -> str:
    """Determine file category from extension"""
    ext = extension.lower()
    for category, extensions in settings.FILE_EXPLORER_ALLOWED_EXTENSIONS.items():
        if ext in extensions:
            return category
    return 'unknown'

# Views
@ensure_csrf_cookie
@require_GET
def index(request: HttpRequest):
    """Render the main file explorer page"""
    return render(request, 'explorer/index.html')

@require_http_methods(["POST"])
@rate_limit(10)  # Limit root folder changes
def set_root(request: HttpRequest):
    """Set the root folder dynamically with security validation"""
    try:
        data = json.loads(request.body)
        folder_path = data.get('folderPath', '').strip()
        
        if not folder_path:
            return JsonResponse({'error': 'Folder path is required'}, status=400)
        
        # Sanitize input
        folder_path = SecurityValidator.sanitize_path(folder_path)
        
        try:
            folder_path_obj = Path(folder_path).resolve()
        except (OSError, ValueError) as e:
            logger.warning(f'Invalid path provided: {folder_path} - {e}')
            return JsonResponse({'error': 'Invalid folder path'}, status=400)
        
        if not folder_path_obj.exists():
            return JsonResponse({'error': 'Path does not exist'}, status=400)
        
        if not folder_path_obj.is_dir():
            return JsonResponse({'error': 'Path is not a directory'}, status=400)
        
        # Check if user has read permissions
        if not os.access(folder_path_obj, os.R_OK):
            logger.warning(f'Access denied to folder: {folder_path_obj}')
            return JsonResponse({'error': 'Permission denied'}, status=403)
        
        # Store in session
        request.session['root_folder'] = str(folder_path_obj)
        logger.info(f'Root folder set: {folder_path_obj}')
        
        return JsonResponse({
            'success': True,
            'rootPath': str(folder_path_obj),
            'folderName': escape(folder_path_obj.name)
        })
    except json.JSONDecodeError:
        return JsonResponse({'error': 'Invalid JSON'}, status=400)
    except Exception as e:
        logger.error(f'Error setting root folder: {e}', exc_info=True)
        return JsonResponse({'error': 'Internal server error'}, status=500)

@require_GET
def get_root_info(request: HttpRequest):
    """Get current root folder information"""
    root_folder = get_root_folder(request)
    
    if not root_folder:
        return JsonResponse({
            'rootPath': None,
            'folderName': None,
            'configured': False
        })
    
    return JsonResponse({
        'rootPath': str(root_folder),
        'folderName': escape(root_folder.name),
        'configured': True
    })

@require_GET
@rate_limit()
def get_folders(request: HttpRequest, folder_path: str = ''):
    """Get folder structure with security validation"""
    try:
        root_folder = get_root_folder(request)
        if not root_folder:
            return JsonResponse({'error': 'Root folder not configured'}, status=400)
        
        # Sanitize and construct path
        folder_path = SecurityValidator.sanitize_path(folder_path)
        full_path = root_folder / folder_path if folder_path else root_folder
        
        # Security validation
        is_valid, error_msg = SecurityValidator.validate_path(root_folder, full_path)
        if not is_valid:
            return JsonResponse({'error': error_msg}, status=403)
        
        # Check cache
        cache_key = f'folder_structure_{request.session.session_key}_{folder_path}'
        cached_data = cache.get(cache_key)
        if cached_data:
            return JsonResponse(cached_data)
        
        structure = {'folders': [], 'files': []}
        
        try:
            items = sorted(full_path.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        except PermissionError:
            logger.warning(f'Permission denied reading folder: {full_path}')
            return JsonResponse({'error': 'Permission denied'}, status=403)
        
        for item in items:
            try:
                # Skip hidden files and system files
                if item.name.startswith('.') or item.name.startswith('$'):
                    continue
                
                if item.is_dir():
                    relative_path = str(item.relative_to(root_folder)).replace('\\', '/')
                    structure['folders'].append({
                        'name': escape(item.name),
                        'path': relative_path,
                        'subFolders': []  # Lazy loading
                    })
                else:
                    # Validate file extension
                    is_valid, _ = SecurityValidator.validate_file_extension(item)
                    if not is_valid:
                        continue
                    
                    relative_path = str(item.relative_to(root_folder)).replace('\\', '/')
                    structure['files'].append({
                        'name': escape(item.name),
                        'path': relative_path
                    })
            except (PermissionError, OSError):
                continue
        
        # Cache for 5 minutes
        cache.set(cache_key, structure, 300)
        
        return JsonResponse(structure)
    except Exception as e:
        logger.error(f'Error getting folders: {e}', exc_info=True)
        return JsonResponse({'error': 'Internal server error'}, status=500)

@require_GET
@rate_limit()
def get_home_structure(request: HttpRequest):
    """Get the root folder structure"""
    try:
        root_folder = get_root_folder(request)
        if not root_folder:
            return JsonResponse({'error': 'Root folder not configured'}, status=400)
        
        # Check cache
        cache_key = f'home_structure_{request.session.session_key}'
        cached_data = cache.get(cache_key)
        if cached_data:
            return JsonResponse(cached_data, safe=False)
        
        structure = []
        try:
            items = sorted(root_folder.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        except PermissionError:
            return JsonResponse({'error': 'Permission denied'}, status=403)
        
        for item in items:
            try:
                if item.is_dir() and not item.name.startswith('.') and not item.name.startswith('$'):
                    structure.append({
                        'name': escape(item.name),
                        'subFolders': []
                    })
            except (PermissionError, OSError):
                continue
        
        # Cache for 5 minutes
        cache.set(cache_key, structure, 300)
        
        return JsonResponse(structure, safe=False)
    except Exception as e:
        logger.error(f'Error getting home structure: {e}', exc_info=True)
        return JsonResponse({'error': 'Internal server error'}, status=500)

@require_GET
@rate_limit()
def get_file_content(request: HttpRequest, file_path: str):
    """Get file content with security validation"""
    try:
        root_folder = get_root_folder(request)
        if not root_folder:
            return JsonResponse({'error': 'Root folder not configured'}, status=400)
        
        # Sanitize path
        file_path = SecurityValidator.sanitize_path(file_path)
        full_path = root_folder / file_path
        
        # Security validations
        is_valid, error_msg = SecurityValidator.validate_path(root_folder, full_path)
        if not is_valid:
            return JsonResponse({'error': error_msg}, status=403)
        
        if not full_path.is_file():
            return JsonResponse({'error': 'Not a file'}, status=400)
        
        is_valid, error_msg = SecurityValidator.validate_file_extension(full_path)
        if not is_valid:
            return JsonResponse({'error': error_msg}, status=403)
        
        is_valid, error_msg = SecurityValidator.validate_file_size(full_path)
        if not is_valid:
            return JsonResponse({'error': error_msg}, status=400)
        
        # Read file content
        file_info = read_file_content_safe(full_path)
        return JsonResponse(file_info)
    except Exception as e:
        logger.error(f'Error reading file: {e}', exc_info=True)
        return JsonResponse({'error': 'Internal server error'}, status=500)

def read_file_content_safe(file_path: Path) -> Dict:
    """Safely read file content with proper error handling"""
    try:
        stats = file_path.stat()
        ext = file_path.suffix.lower()
        category = get_file_category(ext)
        
        file_info = {
            'size': stats.st_size,
            'modified': stats.st_mtime,
            'type': ext[1:] if ext else 'unknown',
            'category': category,
            'isText': category in ['text', 'code'],
            'isBinary': category in ['office', 'image'],
            'content': '',
            'error': None,
            'downloadable': False
        }
        
        if category == 'office':
            file_info['downloadable'] = True
            file_info['content'] = get_office_file_message(file_path, ext)
        elif category == 'image':
            file_info['content'] = 'Image files cannot be displayed as text. Use download to view.'
            file_info['downloadable'] = True
        elif category in ['text', 'code']:
            # Safely read text files
            encodings = ['utf-8', 'latin-1', 'cp1252']
            content = None
            
            for encoding in encodings:
                try:
                    with open(file_path, 'r', encoding=encoding) as f:
                        content = f.read(settings.FILE_EXPLORER_MAX_FILE_SIZE)
                    break
                except (UnicodeDecodeError, LookupError):
                    continue
            
            if content is None:
                file_info['content'] = 'Unable to decode file content.'
                file_info['error'] = 'Encoding error'
            else:
                file_info['content'] = escape(content)
        else:
            file_info['content'] = 'Unsupported file type'
            file_info['downloadable'] = True
        
        return file_info
    except Exception as e:
        logger.error(f'Error reading file content: {e}')
        return {
            'error': 'Unable to read file',
            'content': 'An error occurred while reading the file.',
            'size': 0,
            'modified': 0,
            'type': 'unknown'
        }

def get_office_file_message(file_path: Path, ext: str) -> str:
    """Get message for office files"""
    file_types = {
        '.pdf': ('PDF Document', 'PDF viewer'),
        '.xlsx': ('Excel Spreadsheet', 'Microsoft Excel, LibreOffice Calc, or Google Sheets'),
        '.xls': ('Excel Spreadsheet (Legacy)', 'Microsoft Excel or LibreOffice Calc'),
        '.docx': ('Word Document', 'Microsoft Word, LibreOffice Writer, or Google Docs'),
        '.doc': ('Word Document (Legacy)', 'Microsoft Word or LibreOffice Writer'),
        '.pptx': ('PowerPoint Presentation', 'Microsoft PowerPoint, LibreOffice Impress, or Google Slides'),
        '.ppt': ('PowerPoint Presentation (Legacy)', 'Microsoft PowerPoint or LibreOffice Impress'),
    }
    
    file_type, viewer = file_types.get(ext, ('Office Document', 'appropriate viewer'))
    
    return f"""{file_type}
{'=' * len(file_type)}
File: {escape(file_path.name)}
Size: {file_path.stat().st_size} bytes

This file requires {viewer} to view properly.
Click the download button to save and open the file."""

@require_GET
@rate_limit()
def download_file(request: HttpRequest, file_path: str):
    """Download file with security validation"""
    try:
        root_folder = get_root_folder(request)
        if not root_folder:
            return JsonResponse({'error': 'Root folder not configured'}, status=400)
        
        # Sanitize path
        file_path = SecurityValidator.sanitize_path(file_path)
        full_path = root_folder / file_path
        
        # Security validations
        is_valid, error_msg = SecurityValidator.validate_path(root_folder, full_path)
        if not is_valid:
            return JsonResponse({'error': error_msg}, status=403)
        
        if not full_path.is_file():
            return JsonResponse({'error': 'Not a file'}, status=400)
        
        is_valid, error_msg = SecurityValidator.validate_file_extension(full_path)
        if not is_valid:
            return JsonResponse({'error': error_msg}, status=403)
        
        is_valid, error_msg = SecurityValidator.validate_file_size(full_path)
        if not is_valid:
            return JsonResponse({'error': error_msg}, status=400)
        
        # Determine mime type
        mime_type, _ = mimetypes.guess_type(str(full_path))
        if mime_type is None:
            mime_type = 'application/octet-stream'
        
        # Log download
        logger.info(f'File download: {full_path}')
        
        response = FileResponse(open(full_path, 'rb'), content_type=mime_type)
        response['Content-Disposition'] = f'attachment; filename="{escape(full_path.name)}"'
        response['X-Content-Type-Options'] = 'nosniff'
        return response
    except Exception as e:
        logger.error(f'Error downloading file: {e}', exc_info=True)
        return JsonResponse({'error': 'Internal server error'}, status=500)
