# rosdistro conformity

Checks every source repository of the active ROS 2 distributions for dependencies that
the code uses but `package.xml` doesn't declare, and for the
[REP 149](https://ros.org/reps/rep-0149.html) manifest rules, and publishes the results
as a static website on GitHub Pages.

The code is being added in a series of pull requests; full documentation follows.

## License

[Apache-2.0](LICENSE)
