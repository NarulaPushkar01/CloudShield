import React from "react";
export default class ErrorBoundary extends React.Component {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidCatch(error) {
    console.error("Page render failed", error);
  }
  render() {
    return this.state.failed ? (
      <section className="page">
        <h1>This page could not be displayed</h1>
        <p>Your navigation remains available. Try reopening this page.</p>
        <button onClick={() => this.setState({ failed: false })}>
          Retry page
        </button>
      </section>
    ) : (
      this.props.children
    );
  }
}
