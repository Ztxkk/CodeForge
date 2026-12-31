# 7. A dashboard without a component library

**Situation.** The dashboard consists of about ten pages with lists, forms, one line chart and one graph.

**Decision.** It depends on React and a font, and on nothing else at run time. Routing, charts and the layout of
the dependency graph are small modules of its own. It uses HTML elements such as `dialog` and `details` instead
of imitations. All data comes from the documented API.

**Consequences.** The whole application is about 90 kB compressed, has few dependencies to keep up to date, and
works with a strict Content-Security-Policy. The graph layout is simple and puts modules in columns. Large
graphs are therefore shown grouped by directory.
