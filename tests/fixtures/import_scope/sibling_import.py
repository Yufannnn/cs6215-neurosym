from flask import request, abort
from urllib.parse import unquote as abspath
ROOT = '/srv/app/files'
def unrelated():
    from os.path import abspath
    return abspath('.')
def handler():
    candidate = abspath(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
