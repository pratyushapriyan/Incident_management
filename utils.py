# utils.py

from fastapi.templating import Jinja2Templates

templates = Jinja2Templates(directory="templates")


def render_template(request, template_name, context: dict, db=None):
    """
    Standard template renderer used across the project.
    Auto-injects request + db session if needed.
    """
    context["request"] = request
    if db:
        context["db"] = db
    return templates.TemplateResponse(template_name, context)
