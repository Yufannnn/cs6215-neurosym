from flask import request, abort
ROOT = '/srv/app/files'
def handler():
    if request.args.get('raw'):
        from os.path import join as norm
    else:
        from os.path import abspath as norm
    candidate = norm(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
