"""REP 149 condition expression helpers backed by ``catkin_pkg.condition``."""
from catkin_pkg.condition import evaluate_condition


def active(condition, env):
    """True if a tag with this condition applies in env.

    An invalid condition counts as active so the policy reports it separately.
    """
    if not condition:
        return True
    try:
        return bool(evaluate_condition(condition, env))
    except ValueError:
        return True


def error(condition):
    """None if the condition is valid REP 149 syntax, else the parse error message."""
    try:
        evaluate_condition(condition, {})
        return None
    except ValueError as e:
        return str(e)


def ros2_env(distro):
    return {'ROS_VERSION': '2', 'ROS_DISTRO': distro, 'ROS_PYTHON_VERSION': '3'}
